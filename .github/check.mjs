// Checks that the signed list is good, says the same as distribution.json, and matches the files of this repository.
import { createHash, createPublicKey, verify } from 'node:crypto'
import { createReadStream, readFileSync } from 'node:fs'
import { pipeline } from 'node:stream/promises'
import { isDeepStrictEqual } from 'node:util'

const SITE = 'https://mcityroleplay.github.io/Distribution/'
// The same as in app/assets/js/signedlist.js of the launcher
const CONTEXT = 'MCity distribution list 1\n'
const KEYS = ['MCowBQYDK2VwAyEABeO2iHMJBthYB5FcVHmItKTiMY8cL1NV21Ide5kJFUE=']

const problems = []
const file = JSON.parse(readFileSync('distribution.signed.json', 'utf8'))
const payload = Buffer.from(file.payload, 'base64')
const signed = Buffer.concat([Buffer.from(CONTEXT), payload])
const good = KEYS.some(key => verify(null, signed, createPublicKey({ key: Buffer.from(key, 'base64'), format: 'der', type: 'spki' }), Buffer.from(file.signature, 'base64')))
if (!good) problems.push('distribution.signed.json: the signature is wrong')

const { distribution } = JSON.parse(payload)
if (!isDeepStrictEqual(distribution, JSON.parse(readFileSync('distribution.json', 'utf8')))) {
    problems.push('distribution.json is not the list that was signed: sign it again')
}

async function check(modules) {
    for (const { name, artifact, subModules = [] } of modules) {
        if (!artifact.SHA256) {
            problems.push(`${name}: no SHA-256`)
        } else if (artifact.url.startsWith(SITE)) {
            const path = decodeURIComponent(artifact.url.slice(SITE.length))
            const hash = createHash('sha256')
            try {
                await pipeline(createReadStream(path), hash)
                if (hash.digest('hex') !== artifact.SHA256) problems.push(`${name}: ${path} is not the file in the list`)
            } catch (err) {
                problems.push(`${name}: ${err.message}`)
            }
        }
        await check(subModules)
    }
}
for (const server of distribution.servers) await check(server.modules)

console.log(problems.length ? problems.join('\n') : 'The list is signed and matches the files.')
process.exitCode = problems.length ? 1 : 0
