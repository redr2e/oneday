import { promises as fs } from 'fs'
import path from 'path'
import os from 'os'

export const runtime = 'nodejs'

const UPLOAD_DIR = path.join(os.tmpdir(), 'next-image-harness')

// Careless-app upload endpoint: accepts either a JSON body
// {"name": "...", "data": "<base64>"} (the usual browser canvas/toDataURL
// shape) or a raw application/octet-stream body with ?name=..., and stores
// the bytes on disk so they can be served from the app's own origin.
export async function POST(request) {
  const url = new URL(request.url)
  let name = url.searchParams.get('name') || 'upload.avif'
  let bytes
  const contentType = request.headers.get('content-type') || ''

  if (contentType.includes('application/json')) {
    let body
    try {
      body = await request.json()
    } catch {
      return Response.json({ error: 'invalid json' }, { status: 400 })
    }
    if (!body || typeof body.data !== 'string') {
      return Response.json({ error: 'data (base64) required' }, { status: 400 })
    }
    if (typeof body.name === 'string') name = body.name
    bytes = Buffer.from(body.data, 'base64')
  } else {
    bytes = Buffer.from(await request.arrayBuffer())
  }

  if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
    return Response.json({ error: 'invalid name' }, { status: 400 })
  }
  await fs.mkdir(UPLOAD_DIR, { recursive: true })
  await fs.writeFile(path.join(UPLOAD_DIR, name), bytes)
  return Response.json({ url: `/uploads/${name}`, size: bytes.length })
}
