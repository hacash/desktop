// node --experimental-strip-types --test ui/tests/sync.mjs
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { progress, sampleRate, speedChanged, duration } from '../src/sync.ts'

test('ETA pauses across sharp speed changes and returns after steady progress', () => {
  const history = []
  let height = 0
  for (let t = 0; t <= 90; t += 2) {
    height += t <= 30 || t > 75 ? 1500 : 4
    sampleRate(history, height, t * 1000)
    if ([0, 30, 68].includes(t)) assert.equal(speedChanged(history), false)
    if ([36, 82].includes(t)) assert.equal(speedChanged(history), true)
  }
  sampleRate(history, null, 92000)
  assert.equal(speedChanged(history), false)
})

test('percent waits for a peer and completion waits for the node', () => {
  assert.equal(progress('200', null, false), null)
  assert.equal(progress(null, 200, false), null)
  assert.equal(progress('812601', 812602, false).percent, 99.99)
  assert.equal(progress('812602', 812602, false).percent, null)
  assert.deepEqual(progress('812602', 812602, true), { remaining: 0, percent: 100 })
  assert.equal(progress('0', 0, true).percent, 100)
  assert.equal(progress('200', 201, false).remaining, 1)
  assert.equal(progress('200', Number.MAX_SAFE_INTEGER + 1, false), null)
})

test('rate resets on a reorg, suspension or restart', () => {
  const samples = []
  assert.equal(sampleRate(samples, 0, 0), null)
  assert.equal(sampleRate(samples, 100, 2000), null)
  assert.equal(sampleRate(samples, 250, 5000), 50)
  assert.equal(sampleRate(samples, 249, 6000), null)
  assert.equal(sampleRate(samples, 300, 26000), null)
  assert.equal(sampleRate(samples, null, 28000), null)
  assert.equal(samples.length, 0)
  for (let i = 0; i <= 60; i++) sampleRate(samples, 10, 1000 * i)
  assert.equal(sampleRate(samples, 10, 61000), 0)
  assert.equal(samples.length, 31)
  assert.equal(duration(3601, true), '1 小时 1 分钟')
  assert.equal(duration(42, false), '< 1 min')
})
