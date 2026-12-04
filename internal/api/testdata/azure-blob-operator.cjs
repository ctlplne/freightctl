'use strict';
// The receiver operator's own tool for the stock Azurite journey. It uses
// Microsoft's @azure/storage-blob client with the account key, which only
// the operator holds, and never freightctl code. freightctl gets a SAS.
//
// Environment: FC_AZ_ACCOUNT, FC_AZ_KEY (base64 account key), FC_AZ_ENDPOINT
// (https://127.0.0.1:<port>/<account>), NODE_EXTRA_CA_CERTS.
const {
  BlobServiceClient,
  StorageSharedKeyCredential,
  generateBlobSASQueryParameters,
  ContainerSASPermissions,
  SASProtocol,
} = require('@azure/storage-blob');

const [, , command, ...args] = process.argv;
const credential = new StorageSharedKeyCredential(process.env.FC_AZ_ACCOUNT, process.env.FC_AZ_KEY);
const service = new BlobServiceClient(process.env.FC_AZ_ENDPOINT, credential);
const blob = (container, name) => service.getContainerClient(container).getBlockBlobClient(name);
const BLOCK = 8 << 20;

async function stdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks);
}

const absent = (e) => e.statusCode === 404;

async function main() {
  switch (command) {
    case 'mkcontainer':
      await service.getContainerClient(args[0]).create();
      return;
    case 'sas': {
      // A container-scoped service SAS: args are container and permissions.
      const query = generateBlobSASQueryParameters(
        {
          containerName: args[0],
          permissions: ContainerSASPermissions.parse(args[1]),
          startsOn: new Date(Date.now() - 5 * 60 * 1000),
          expiresOn: new Date(Date.now() + 2 * 60 * 60 * 1000),
          protocol: SASProtocol.Https,
        },
        credential,
      );
      process.stdout.write(query.toString());
      return;
    }
    case 'put': {
      // Put a whole blob from stdin, with optional metadata JSON.
      const data = await stdin();
      await blob(args[0], args[1]).uploadData(data, { metadata: args[2] ? JSON.parse(args[2]) : undefined });
      return;
    }
    case 'stat': {
      try {
        const p = await blob(args[0], args[1]).getProperties();
        process.stdout.write(JSON.stringify({ exists: true, etag: p.etag, size: p.contentLength, blob_type: p.blobType, metadata: p.metadata || {} }));
      } catch (e) {
        if (!absent(e)) throw e;
        process.stdout.write(JSON.stringify({ exists: false }));
      }
      return;
    }
    case 'cat':
      process.stdout.write(await blob(args[0], args[1]).downloadToBuffer());
      return;
    case 'count': {
      let n = 0;
      for await (const _ of service.getContainerClient(args[0]).listBlobsFlat()) n++;
      process.stdout.write(String(n));
      return;
    }
    case 'blocks': {
      // Committed and uncommitted block names and sizes of one blob.
      try {
        const list = await blob(args[0], args[1]).getBlockList('all');
        const view = (blocks) => (blocks || []).map((b) => ({ name: b.name, size: b.size }));
        process.stdout.write(JSON.stringify({ committed: view(list.committedBlocks), uncommitted: view(list.uncommittedBlocks) }));
      } catch (e) {
        if (!absent(e)) throw e;
        process.stdout.write(JSON.stringify({ committed: [], uncommitted: [] }));
      }
      return;
    }
    case 'stage-foreign': {
      // Someone else stages blocks of the file on stdin under their own IDs
      // (the same ID length as freightctl's, as Azure requires) and never
      // commits them.
      const data = await stdin();
      const client = blob(args[0], args[1]);
      for (let i = 0, offset = 0; offset < data.length; i++, offset += BLOCK) {
        const id = Buffer.concat([Buffer.from('foreign-block-ids'), Buffer.alloc(3, i)]).toString('base64');
        await client.stageBlock(id, data.subarray(offset, offset + BLOCK), Math.min(BLOCK, data.length - offset));
      }
      return;
    }
    case 'restage': {
      // A writer with rights to the blob replaces every staged block,
      // keeping its ID and size, with the same block of the file on stdin.
      // Block IDs carry the block index in their last four bytes.
      const data = await stdin();
      const client = blob(args[0], args[1]);
      const list = await client.getBlockList('uncommitted');
      for (const b of list.uncommittedBlocks || []) {
        const index = Buffer.from(b.name, 'base64').readUInt32BE(16);
        const part = data.subarray(index * BLOCK, index * BLOCK + b.size);
        await client.stageBlock(b.name, part, part.length);
      }
      process.stdout.write(String((list.uncommittedBlocks || []).length));
      return;
    }
    default:
      throw new Error('unknown command');
  }
}

main().catch((e) => {
  process.stderr.write(`${e.statusCode || ''} ${e.code || ''} ${e.message}\n`);
  process.exit(1);
});
