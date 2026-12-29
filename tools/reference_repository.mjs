// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
//
// Write a synthetic repository by the reference implementation of the AT Protocol
// as JSON to standard output. The result is
// crates/purrack-repo/tests/fixture/reference.json.
//
// Run it in a folder of its own that has these packages:
//
//   npm install --ignore-scripts @atproto/repo@0.13.0 @atproto/crypto@0.5.9
//   node reference_repository.mjs
//
// The library takes the revisions from the clock, so each run gives other commits.
// The key follows from a public seed and protects nothing.

import { createHash } from 'node:crypto'
import { Secp256k1Keypair } from '@atproto/crypto'
import { encode } from '@atproto/lex-cbor'
import {
  MemoryBlockstore,
  Repo,
  WriteOpAction,
  blocksToCarFile,
  getFullRepo,
} from '@atproto/repo'

const did = 'did:web:reference.test'
const sha256 = (data) => createHash('sha256').update(data).digest()
const key = await Secp256k1Keypair.import(sha256('purrack fixture: reference repository'))
const collection = 'test.purrack.note'

const note = (number, text) => [
  `${collection}/${String(number).padStart(3, '0')}`,
  text === null ? null : { $type: collection, number, text },
]
const notes = (from, to, step, text) => {
  const writes = []
  for (let number = from; number < to; number += step) writes.push(note(number, text))
  return writes
}

// What happened, and the records written. Null is a deletion.
const story = [
  ['The account writes its first records.', notes(0, 80, 2, 'Meow.')],
  ['One record comes.', notes(61, 62, 1, 'Purr.')],
  ['One record goes.', notes(62, 63, 1, null)],
  ['Nothing changes.', []],
  [
    'Records come, change and go.',
    [...notes(1, 40, 8, 'Purr.'), ...notes(0, 40, 8, 'Hiss.'), ...notes(50, 80, 10, null)],
  ],
]

const hex = (bytes) => Buffer.from(bytes).toString('hex')
const storage = new MemoryBlockstore()
const present = new Set()
const commits = []
let repo = null
for (const [event, writes] of story) {
  const operations = writes.map(([path, record]) => {
    const [collection, rkey] = path.split('/')
    if (record === null) return { action: WriteOpAction.Delete, collection, rkey }
    const action = present.has(path) ? WriteOpAction.Update : WriteOpAction.Create
    return { action, collection, rkey, record }
  })
  for (const [path, record] of writes) record ? present.add(path) : present.delete(path)
  const commit = repo
    ? await repo.formatCommit(operations, key)
    : await Repo.formatInitCommit(storage, did, key, operations)
  const first = repo === null
  await storage.applyCommit(commit)
  repo = await Repo.load(storage, commit.cid)
  const { sig, ...content } = repo.commit
  const last = commits.length === story.length - 1
  const file = []
  for await (const part of getFullRepo(storage, commit.cid)) file.push(part)
  commits.push({
    event,
    document: {
      id: did,
      verificationMethod: [
        {
          id: `${did}#atproto`,
          type: 'Multikey',
          controller: did,
          publicKeyMultibase: key.did().slice('did:key:'.length),
        },
      ],
    },
    signer: key.did(),
    messageSha256: hex(sha256(encode(content))),
    signature: hex(sig),
    rev: content.rev,
    data: content.data.toString(),
    commit: commit.cid.toString(),
    writes: writes.map(([path, record]) => ({ path, record })),
    records: present.size,
    car: first || last ? hex(Buffer.concat(file)) : null,
    // What the server sends to its subscribers.
    slice: first ? null : hex(await blocksToCarFile(commit.cid, commit.relevantBlocks)),
  })
}
const license = [
  'SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.',
  'SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0',
]
const text = 'Synthetic data, written by @atproto/repo 0.13.0. The key follows from a public seed.'
process.stdout.write(`${JSON.stringify({ license, note: text, did, commits }, null, 2)}\n`)
