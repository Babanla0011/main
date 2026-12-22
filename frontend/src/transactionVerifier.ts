import { rpc, xdr } from '@stellar/stellar-sdk'

const RPC_URL = import.meta.env.VITE_STELLAR_RPC_URL ?? 'https://soroban-testnet.stellar.org'

export type TransactionStatus = 'confirmed' | 'pending' | 'failed' | 'missing'

export type TransactionVerification = {
  status: TransactionStatus
  txHash: string
  ledger?: number
  createdAt?: number
  contractMatch?: boolean
  operationCount?: number
}

export function createServer(url?: string): rpc.Server {
  return new rpc.Server(url ?? RPC_URL)
}

export async function verifyTransactionStatus(
  txHash: string,
  expectedContractId?: string,
  server?: rpc.Server,
): Promise<TransactionVerification> {
  const srv = server ?? createServer()
  const response = await srv.getTransaction(txHash)

  switch (response.status) {
    case rpc.Api.GetTransactionStatus.NOT_FOUND:
      return { status: 'missing', txHash }

    case rpc.Api.GetTransactionStatus.FAILED:
      return buildResult(response, txHash, 'failed', expectedContractId)

    case rpc.Api.GetTransactionStatus.SUCCESS:
      return buildResult(response, txHash, 'confirmed', expectedContractId)

    default:
      return { status: 'missing', txHash }
  }
}

function buildResult(
  response: rpc.Api.GetFailedTransactionResponse | rpc.Api.GetSuccessfulTransactionResponse,
  txHash: string,
  status: 'failed' | 'confirmed',
  expectedContractId?: string,
): TransactionVerification {
  const envelopeXdr = response.envelopeXdr.toXDR()
  const contractMatch = expectedContractId
    ? envelopeXdrContainsContractId(envelopeXdr, expectedContractId)
    : undefined

  const envelope = tryParseEnvelope(response.envelopeXdr)

  return {
    status,
    txHash,
    ledger: response.ledger,
    createdAt: response.createdAt,
    contractMatch,
    operationCount: envelope?.operationCount,
  }
}

function envelopeXdrContainsContractId(xdrBytes: Uint8Array, contractId: string): boolean {
  const hex = contractId.toLowerCase().replace(/^0x/, '')
  const bytesHex = Array.from(xdrBytes, (b) => Number(b).toString(16).padStart(2, '0')).join('')
  return bytesHex.includes(hex)
}

function tryParseEnvelope(envelope: xdr.TransactionEnvelope): { operationCount: number } | null {
  try {
    // stellar-sdk 17 exposes the union as a tagged `type` with plain fields.
    if (envelope.type !== 'envelopeTypeTx') return null
    return { operationCount: envelope.v1.tx.operations.length }
  } catch {
    return null
  }
}

function createAbortError(signal: AbortSignal): unknown {
  if (signal.reason !== undefined) {
    return signal.reason
  }
  return new DOMException('The operation was aborted.', 'AbortError')
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (!signal) {
    return new Promise((resolve) => setTimeout(resolve, ms))
  }
  if (signal.aborted) {
    return Promise.reject(createAbortError(signal))
  }

  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(createAbortError(signal))
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * Poll a transaction's verification status until it is confirmed, failed,
 * maxAttempts/timeoutMs is reached, or `options.signal` is aborted.
 *
 * When `options.signal` is aborted, polling and any pending sleep stop
 * immediately and the returned promise rejects with the signal's abort
 * reason (or a standard `DOMException` with name `'AbortError'`).
 */
export async function pollTransactionStatus(
  txHash: string,
  expectedContractId?: string,
  options?: {
    maxAttempts?: number
    intervalMs?: number
    timeoutMs?: number
    server?: rpc.Server
    signal?: AbortSignal
  },
): Promise<TransactionVerification> {
  const maxAttempts = options?.maxAttempts ?? 10
  const intervalMs = options?.intervalMs ?? 3000
  const timeoutMs = options?.timeoutMs ?? 30000
  const server = options?.server
  const signal = options?.signal

  if (signal?.aborted) {
    throw createAbortError(signal)
  }

  const startTime = Date.now()

  // Check bounded timeout before starting
  if (timeoutMs <= 0) {
    return { status: 'pending', txHash }
  }

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (signal?.aborted) {
      throw createAbortError(signal)
    }

    // Check bounded timeout before each attempt
    if (Date.now() - startTime >= timeoutMs) {
      return { status: 'pending', txHash }
    }

    const result = await verifyTransactionStatus(txHash, expectedContractId, server)

    if (signal?.aborted) {
      throw createAbortError(signal)
    }

    if (result.status === 'confirmed' || result.status === 'failed') {
      return result
    }

    if (attempt < maxAttempts - 1) {
      // Check timeout before sleeping
      const elapsed = Date.now() - startTime
      const remainingTime = timeoutMs - elapsed
      if (remainingTime <= 0) {
        return { status: 'pending', txHash }
      }
      // Sleep for the lesser of intervalMs or remaining time
      const sleepMs = Math.min(intervalMs, remainingTime)
      await sleepWithAbort(sleepMs, signal)
    }
  }

  return { status: 'pending', txHash }
}
