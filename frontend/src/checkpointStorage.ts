import type { IdentityTier, TxState } from './stellar'
import { safeLocalStorage } from './safeStorage'

const CHECKPOINT_STORAGE_KEY = 'harpocrates:evidence-checkpoint'
const CHECKPOINT_VERSION = 1
const PBKDF2_ITERATIONS = 600000

export type SilentWitnessProofData = {
  credentialRoot: string
  nullifier: string
  proof: string
  publicInputs: string
  proofBytes: number
  publicInputBytes: number
}

export type EvidenceStateData = {
  stage: 'idle' | 'hashing' | 'embedding' | 'proving' | 'ready' | 'registering' | 'registered' | 'error'
  tier: IdentityTier
  fileName?: string
  sourceHash?: string
  videoHash?: string
  metadataHash?: string
  proofId?: string
  timestamp?: string
  silentWitness?: SilentWitnessProofData
  txHash?: string
  txStatus?: TxState
  error?: string
  updatedAt: number
}

export interface CheckpointEnvelope {
  v: number
  salt: string
  iv: string
  ct: string
}

const SALT_HEX_LENGTH = 32 // 16 bytes
const IV_HEX_LENGTH = 24 // 12 bytes
const AES_GCM_TAG_HEX_LENGTH = 32 // 16-byte authentication tag
const HEX_PATTERN = /^[0-9a-f]*$/

function isHexOfLength(value: unknown, length: number): value is string {
  return typeof value === 'string' && value.length === length && HEX_PATTERN.test(value)
}

/**
 * Structural check on the stored envelope before any key derivation. Rejects
 * non-object JSON (`null`, arrays, numbers), unsupported versions and salt, iv
 * or ciphertext fields that are not lowercase hex of the expected size.
 */
function isValidEnvelope(value: unknown): value is CheckpointEnvelope {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const env = value as Record<string, unknown>
  if (env.v !== CHECKPOINT_VERSION) return false
  if (!isHexOfLength(env.salt, SALT_HEX_LENGTH)) return false
  if (!isHexOfLength(env.iv, IV_HEX_LENGTH)) return false
  return (
    typeof env.ct === 'string' &&
    env.ct.length > AES_GCM_TAG_HEX_LENGTH &&
    env.ct.length % 2 === 0 &&
    HEX_PATTERN.test(env.ct)
  )
}

/** The decrypted payload must be an object whose `updatedAt` is a finite number. */
function isValidState(value: unknown): value is EvidenceStateData {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const updatedAt = (value as Record<string, unknown>).updatedAt
  return typeof updatedAt === 'number' && Number.isFinite(updatedAt)
}

function bufToHex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

function hexToBuf(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(Math.ceil(hex.length / 2))
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

async function deriveKey(password: string, salt: ArrayBuffer): Promise<CryptoKey> {
  const enc = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits', 'deriveKey']
  )
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false, // extractable
    ['encrypt', 'decrypt']
  )
}

export class CheckpointStorage {
  static hasCheckpoint(): boolean {
    return !!safeLocalStorage.getItem(CHECKPOINT_STORAGE_KEY)
  }

  static async save(password: string, state: EvidenceStateData): Promise<void> {
    const salt = crypto.getRandomValues(new Uint8Array(16))
    const key = await deriveKey(password, salt as unknown as ArrayBuffer)

    const iv = crypto.getRandomValues(new Uint8Array(12))
    const enc = new TextEncoder()
    const pt = enc.encode(JSON.stringify(state))

    const ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv as unknown as ArrayBuffer,
      },
      key,
      pt
    )

    const envelope: CheckpointEnvelope = {
      v: CHECKPOINT_VERSION,
      salt: bufToHex(salt as unknown as ArrayBuffer),
      iv: bufToHex(iv as unknown as ArrayBuffer),
      ct: bufToHex(ct),
    }

    safeLocalStorage.setItem(CHECKPOINT_STORAGE_KEY, JSON.stringify(envelope))
  }

  static async load(password: string, maxAgeMs = 24 * 60 * 60 * 1000): Promise<EvidenceStateData | null> {
    const stored = safeLocalStorage.getItem(CHECKPOINT_STORAGE_KEY)
    if (!stored) return null

    let parsed: unknown
    try {
      parsed = JSON.parse(stored)
    } catch {
      this.clear()
      throw new Error('Checkpoint corrupted')
    }

    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const version = (parsed as Record<string, unknown>).v
      if (version !== CHECKPOINT_VERSION) {
        this.clear()
        throw new Error(`Unsupported checkpoint version: ${String(version)}`)
      }
    }

    if (!isValidEnvelope(parsed)) {
      this.clear()
      throw new Error('Checkpoint corrupted')
    }
    const envelope = parsed

    const salt = hexToBuf(envelope.salt)
    const iv = hexToBuf(envelope.iv)
    const ct = hexToBuf(envelope.ct)

    let pt: ArrayBuffer
    try {
      const key = await deriveKey(password, salt as unknown as ArrayBuffer)
      pt = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: iv as unknown as ArrayBuffer,
        },
        key,
        ct as unknown as ArrayBuffer
      )
    } catch (error) {
      throw new Error('Invalid checkpoint password', { cause: error })
    }

    // AES-GCM authenticated the plaintext, so a malformed payload here means the
    // checkpoint was written in an unexpected shape, not that the password is wrong.
    let state: unknown
    try {
      state = JSON.parse(new TextDecoder().decode(pt))
    } catch {
      this.clear()
      throw new Error('Checkpoint corrupted')
    }
    if (!isValidState(state)) {
      this.clear()
      throw new Error('Checkpoint corrupted')
    }

    if (Date.now() - state.updatedAt > maxAgeMs) {
      this.clear()
      return null // Expired
    }

    return state
  }

  static clear(): void {
    safeLocalStorage.removeItem(CHECKPOINT_STORAGE_KEY)
  }
}
