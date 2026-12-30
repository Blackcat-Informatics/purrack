// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
//
// Read the exports of purrack-repo with the reference implementation of the AT
// Protocol, and compare them with crates/purrack-repo/tests/fixture/reference.json.
//
// The example `reader_inputs` of purrack-repo writes the exports to DIR/out. Run this
// file from a copy in a folder of its own that has these packages:
//
//   npm install --ignore-scripts @atproto/repo@0.13.0 @atproto/crypto@0.5.9
//   node read_repository.mjs FIXTURE DIR
//
// It stops at the first difference. Otherwise it prints what it checked as JSON.
// No gate runs it.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  MemoryBlockstore,
  Repo,
  readCarWithRoot,
  verifyDiffCar,
  verifyProofs,
  verifyRepoCar,
} from '@atproto/repo'

const [fixturePath, directory] = process.argv.slice(2)
assert(fixturePath && directory, 'usage: node read_repository.mjs FIXTURE DIR')
const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'))
const load = (name) => new Uint8Array(readFileSync(join(directory, 'out', name)))
const did = fixture.did
const collection = 'test.purrack.note'
// A valid key that signed none of these commits.
const otherKey = 'did:key:zQ3shokFTS3brHcDQrddoumCUQ6n6Rm3UeNCpHu1kXo8wyJXz'

const checked = {
  repositories: 0,
  records: 0,
  slices: 0,
  writes: 0,
  present: 0,
  absent: 0,
  refused: { account: 0, key: 0, changedByte: 0, changedSignature: 0 },
}
const refuses = async (kind, reason, read) => {
  await assert.rejects(read, reason, kind)
  checked.refused[kind]++
}
const wrongAccount = { message: /^Invalid repo did/ }
const wrongBlock = { message: /^Not a valid CID for bytes/ }
const wrongSignature = { message: /^Invalid signature on commit/ }

// The records by path after each commit, and every path that was ever written.
const state = new Map()
const written = new Set()
let previous = null

for (const [number, step] of fixture.commits.entries()) {
  const before = new Map(state)
  for (const { path, record } of step.writes) {
    written.add(path)
    if (record) state.set(path, record)
    else state.delete(path)
  }

  // The whole repository holds exactly the records of the fixture.
  const bytes = load(`${number}.car`)
  const repository = await verifyRepoCar(bytes, did, step.signer)
  assert.equal(repository.commit.cid.toString(), step.commit)
  assert.equal(repository.commit.rev, step.rev)
  const { root, blocks } = await readCarWithRoot(bytes)
  const read = await Repo.load(new MemoryBlockstore(blocks), root)
  assert.equal((await read.data.getPointer()).toString(), step.data)
  const paths = repository.creates.map((entry) => `${entry.collection}/${entry.rkey}`)
  assert.deepEqual(paths.sort(), [...state.keys()].sort())
  for (const { collection, rkey } of repository.creates) {
    const record = await read.getRecord(collection, rkey)
    assert.deepEqual({ ...record }, state.get(`${collection}/${rkey}`))
    checked.records++
  }
  checked.repositories++

  await refuses('account', wrongAccount, () =>
    verifyRepoCar(bytes, 'did:web:other.test', step.signer))
  await refuses('key', wrongSignature, () => verifyRepoCar(bytes, did, otherKey))
  const broken = bytes.slice()
  broken[broken.length - 5] ^= 1
  await refuses('changedByte', wrongBlock, () => verifyRepoCar(broken, did, step.signer))

  // The slice gives exactly the writes of this commit, over the commit before it.
  if (previous) {
    const slice = await verifyDiffCar(previous, load(`${number}.slice.car`), did, step.signer)
    assert.equal(slice.commit.cid.toString(), step.commit)
    const found = slice.writes.map((write) => [
      `${write.collection}/${write.rkey}`,
      write.action,
      write.action === 'delete' ? null : write.cid.toString(),
    ])
    const expected = []
    for (const { path, record } of step.writes) {
      const action = !record ? 'delete' : before.has(path) ? 'update' : 'create'
      const cid = record ? (await read.data.get(path)).toString() : null
      expected.push([path, action, cid])
    }
    assert.deepEqual(found.sort(), expected.sort())
    checked.writes += found.length
    checked.slices++
  }
  previous = read

  // Each proof shows its claim under this commit, and not the opposite claim.
  const pack = load(`${number}.proofs`)
  const proved = []
  for (let at = 0; at < pack.length; ) {
    const end = pack.indexOf(10, at)
    assert(end > at, 'a proof has a line before it')
    const [rkey, kind, size] = new TextDecoder().decode(pack.subarray(at, end)).split(' ')
    at = end + 1 + Number(size)
    const proof = pack.slice(end + 1, at)
    assert(proof.length > 0 && proof.length === Number(size))
    assert.equal((await readCarWithRoot(proof)).root.toString(), step.commit)
    const cid = await read.data.get(`${collection}/${rkey}`)
    assert.equal(kind, cid ? 'present' : 'absent')
    const holds = async (cid) => {
      const result = await verifyProofs(proof, [{ collection, rkey, cid }], did, step.signer)
      return result.verified.length === 1
    }
    assert(await holds(cid), rkey)
    assert(!(await holds(cid ? null : root)), rkey)
    checked[kind]++
    proved.push(rkey)
  }
  // Every path ever written has one proof, and so has one path that never was.
  const keys = [...written].map((path) => path.slice(collection.length + 1))
  assert.deepEqual(proved.sort(), [...keys, 'zzz-absent'].sort())
}

// The first commit as the fixture states it, and with one bit of its signature changed.
const { signer } = fixture.commits[0]
const first = await verifyRepoCar(load('orig.car'), did, signer)
assert.equal(first.commit.cid.toString(), fixture.commits[0].commit)
assert.equal(first.commit.rev, fixture.commits[0].rev)
await refuses('changedSignature', wrongSignature, () =>
  verifyRepoCar(load('changed.car'), did, signer))

console.log(JSON.stringify(checked))
