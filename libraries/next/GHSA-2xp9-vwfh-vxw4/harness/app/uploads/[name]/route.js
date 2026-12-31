import { promises as fs } from 'fs'
import path from 'path'
import os from 'os'

export const runtime = 'nodejs'

const UPLOAD_DIR = path.join(os.tmpdir(), 'next-image-harness')

// Serves the uploaded bytes from the same origin, as an avatar/attachment
// route of a typical Next.js app would.
export async function GET(_request, { params }) {
  const { name } = await params
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
    return new Response('bad name', { status: 400 })
  }
  try {
    const data = await fs.readFile(path.join(UPLOAD_DIR, name))
    return new Response(data, {
      headers: {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'no-store',
      },
    })
  } catch {
    return new Response('not found', { status: 404 })
  }
}
