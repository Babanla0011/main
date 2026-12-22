import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { CheckpointStorage, type EvidenceStateData } from './checkpointStorage'

describe('CheckpointStorage', () => {
  beforeEach(() => {
    CheckpointStorage.clear()
  })

  afterEach(() => {
    vi.restoreAllMocks()
    CheckpointStorage.clear()
  })

  it('saves and loads a valid checkpoint', async () => {
    const state: EvidenceStateData = {
      stage: 'hashing',
      tier: 'silent',
      fileName: 'test.mp4',
      updatedAt: Date.now(),
    }
    const password = 'test-password'

    await CheckpointStorage.save(password, state)
    expect(CheckpointStorage.hasCheckpoint()).toBe(true)

    const loaded = await CheckpointStorage.load(password)
    expect(loaded).toBeDefined()
    expect(loaded?.stage).toBe('hashing')
    expect(loaded?.fileName).toBe('test.mp4')
  })

  it('fails to load with incorrect password', async () => {
    const state: EvidenceStateData = {
      stage: 'hashing',
      tier: 'silent',
      fileName: 'test.mp4',
      updatedAt: Date.now(),
    }

    await CheckpointStorage.save('correct-password', state)

    await expect(CheckpointStorage.load('wrong-password')).rejects.toThrow('Invalid checkpoint password')
  })

  it('expires old checkpoints', async () => {
    const state: EvidenceStateData = {
      stage: 'hashing',
      tier: 'silent',
      fileName: 'test.mp4',
      updatedAt: Date.now() - 2 * 60 * 60 * 1000, // 2 hours ago
    }

    await CheckpointStorage.save('pwd', state)
    
    // Max age 1 hour
    const loaded = await CheckpointStorage.load('pwd', 60 * 60 * 1000)
    expect(loaded).toBeNull()
    expect(CheckpointStorage.hasCheckpoint()).toBe(false)
  })

  // Each save/load derives a PBKDF2 key (600k iterations), so allow the same
  // headroom as the slower credentialVault tests.
  describe('envelope validation (ported from the removed src/lib copy)', { timeout: 25000 }, () => {
    const KEY = 'harpocrates:evidence-checkpoint'
    const validState = (): EvidenceStateData => ({ stage: 'hashing', tier: 'silent', updatedAt: Date.now() })

    async function storedEnvelope(): Promise<Record<string, unknown>> {
      await CheckpointStorage.save('pwd', validState())
      return JSON.parse(localStorage.getItem(KEY)!)
    }

    function store(value: unknown) {
      localStorage.setItem(KEY, typeof value === 'string' ? value : JSON.stringify(value))
    }

    it('discards truncated JSON', async () => {
      const raw = JSON.stringify(await storedEnvelope())
      store(raw.slice(0, raw.length / 2))
      await expect(CheckpointStorage.load('pwd')).rejects.toThrow('Checkpoint corrupted')
      expect(CheckpointStorage.hasCheckpoint()).toBe(false)
    })

    it.each([
      ['null', 'null'],
      ['an array', '[]'],
      ['a number', '42'],
      ['a string', '"checkpoint"'],
    ])('discards an envelope that is %s instead of throwing a TypeError', async (_label, raw) => {
      store(raw)
      await expect(CheckpointStorage.load('pwd')).rejects.toThrow('Checkpoint corrupted')
      expect(CheckpointStorage.hasCheckpoint()).toBe(false)
    })

    it('discards a wrong envelope version', async () => {
      store({ ...(await storedEnvelope()), v: 2 })
      await expect(CheckpointStorage.load('pwd')).rejects.toThrow('Unsupported checkpoint version: 2')
      expect(CheckpointStorage.hasCheckpoint()).toBe(false)
    })

    it.each([
      ['salt is missing', { salt: undefined }],
      ['salt is not hex', { salt: 'zz'.repeat(16) }],
      ['salt is too short', { salt: 'ab'.repeat(15) }],
      ['iv is too long', { iv: 'ab'.repeat(13) }],
      ['iv is a number', { iv: 123 }],
      ['ct is empty', { ct: '' }],
      ['ct is shorter than the GCM tag', { ct: 'ab'.repeat(16) }],
      ['ct has odd length', { ct: 'a'.repeat(65) }],
    ])('discards an envelope where %s, before key derivation', async (_label, override) => {
      const deriveSpy = vi.spyOn(crypto.subtle, 'deriveKey')
      store({ ...(await storedEnvelope()), ...override })
      deriveSpy.mockClear()
      await expect(CheckpointStorage.load('pwd')).rejects.toThrow('Checkpoint corrupted')
      expect(deriveSpy).not.toHaveBeenCalled()
      expect(CheckpointStorage.hasCheckpoint()).toBe(false)
    })

    it('discards a decrypted state whose updatedAt is not a finite number', async () => {
      // A missing timestamp previously made the age check compare NaN, so the
      // checkpoint never expired.
      await CheckpointStorage.save('pwd', { stage: 'hashing', tier: 'silent' } as unknown as EvidenceStateData)
      await expect(CheckpointStorage.load('pwd')).rejects.toThrow('Checkpoint corrupted')
      expect(CheckpointStorage.hasCheckpoint()).toBe(false)
    })

    it('keeps the checkpoint when only the password is wrong', async () => {
      await CheckpointStorage.save('right', validState())
      await expect(CheckpointStorage.load('wrong')).rejects.toThrow('Invalid checkpoint password')
      expect(CheckpointStorage.hasCheckpoint()).toBe(true)
    })

    it('loads a checkpoint exactly at the max-age boundary', async () => {
      const now = Date.now()
      vi.spyOn(Date, 'now').mockReturnValue(now)
      await CheckpointStorage.save('pwd', { ...validState(), updatedAt: now - 1000 })
      await expect(CheckpointStorage.load('pwd', 1000)).resolves.toMatchObject({ stage: 'hashing' })
    })

    it('returns null when no checkpoint exists', async () => {
      await expect(CheckpointStorage.load('pwd')).resolves.toBeNull()
    })
  })
})
