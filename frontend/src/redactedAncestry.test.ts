import { afterEach, describe, expect, it, vi } from 'vitest'
import { CircuitInputError } from './circuitInputSchema'
import {
  REDACTED_ANCESTRY_ARTIFACT_VERSION,
  generateRedactedAncestryProof,
  verifyRedactedAncestryProof,
  type RedactedAncestryWitness,
} from './redactedAncestry'

vi.mock('@aztec/bb.js', () => ({
  UltraHonkBackend: class {
    async verifyProof() {
      return true
    }

    async destroy() {}
  },
}))

vi.mock('@noir-lang/noir_js', () => ({
  Noir: class {},
}))

const HELPER_PATH = '/noir/redacted_ancestry_helper.json'
const MAIN_PATH = '/noir/redacted_ancestry.json'

const witness: RedactedAncestryWitness = {
  parent_hash_hi: '1',
  parent_hash_lo: '1',
  parent_blinding: '1',
  mask_commitment: '1',
  redaction_seed: '1',
  credential_secret: '1',
  nullifier_secret: '1',
  depth: 1,
}

const validProof = {
  artifactVersion: REDACTED_ANCESTRY_ARTIFACT_VERSION,
  proof: '00',
  publicInputs: '0'.repeat(8 * 64),
}

function okResponse() {
  return new Response('{}', { status: 200 })
}

function failedResponse() {
  return new Response('', { status: 503 })
}

describe('redacted ancestry circuit load retries', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('clears a rejected helper load so the next proof request retries it', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(failedResponse())

    await expect(generateRedactedAncestryProof(witness)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )
    await expect(generateRedactedAncestryProof(witness)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )

    const helperCalls = fetchSpy.mock.calls.filter(([path]) => path === HELPER_PATH)
    const mainCalls = fetchSpy.mock.calls.filter(([path]) => path === MAIN_PATH)
    expect(helperCalls).toHaveLength(2)
    expect(mainCalls).toHaveLength(2)
  })

  it('keeps a successful helper load cached across failed proof requests', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input)
      if (path === HELPER_PATH) return okResponse()
      return failedResponse()
    })

    await expect(generateRedactedAncestryProof(witness)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )
    await expect(generateRedactedAncestryProof(witness)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )

    const helperCalls = fetchSpy.mock.calls.filter(([path]) => path === HELPER_PATH)
    const mainCalls = fetchSpy.mock.calls.filter(([path]) => path === MAIN_PATH)
    expect(helperCalls).toHaveLength(1)
    expect(mainCalls).toHaveLength(2)
  })

  it('retries a rejected main load and caches the subsequent success for verification', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(failedResponse())
      .mockResolvedValue(okResponse())

    await expect(verifyRedactedAncestryProof(validProof)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )
    await expect(verifyRedactedAncestryProof(validProof)).resolves.toBe(true)
    await expect(verifyRedactedAncestryProof(validProof)).resolves.toBe(true)

    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })
})
