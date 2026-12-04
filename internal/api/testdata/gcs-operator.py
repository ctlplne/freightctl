"""The receiver operator's own tool for the Cloud Storage journey.

It uses Google's google-cloud-storage client, unchanged, against the
testbench named by FC_GCS_ENDPOINT, trusting the CA in REQUESTS_CA_BUNDLE.
The testbench does not check credentials, so the operator is anonymous.

  mkbucket BUCKET
  put BUCKET NAME [METADATA-JSON]   (bytes on stdin)
  stat BUCKET NAME                  (JSON on stdout)
  cat BUCKET NAME                   (bytes on stdout)
  count BUCKET                      (live objects)
"""

import json
import os
import sys

from google.auth.credentials import AnonymousCredentials
from google.cloud import storage


def main(argv):
    client = storage.Client(project="freightctl-receiver", credentials=AnonymousCredentials(),
                            client_options={"api_endpoint": os.environ["FC_GCS_ENDPOINT"]})
    command, bucket = argv[1], argv[2]
    if command == "mkbucket":
        client.create_bucket(bucket)
        return
    if command == "count":
        sys.stdout.write(str(sum(1 for _ in client.list_blobs(bucket))))
        return
    name = argv[3]
    if command == "put":
        blob = client.bucket(bucket).blob(name)
        if len(argv) > 4:
            blob.metadata = json.loads(argv[4])
        blob.upload_from_string(sys.stdin.buffer.read(), content_type="application/octet-stream")
        return
    blob = client.bucket(bucket).get_blob(name)
    if command == "stat":
        if blob is None:
            json.dump({"exists": False}, sys.stdout)
            return
        metadata = {k: v for k, v in (blob.metadata or {}).items() if k.startswith("freightctl_")}
        json.dump({"exists": True, "generation": str(blob.generation), "size": blob.size, "md5": blob.md5_hash,
                   "crc32c": blob.crc32c, "metadata": metadata}, sys.stdout)
        return
    if command == "cat":
        sys.stdout.buffer.write(blob.download_as_bytes(if_generation_match=blob.generation))
        return
    raise SystemExit("unknown command " + command)


if __name__ == "__main__":
    main(sys.argv)
