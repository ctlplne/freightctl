# Approved script isolation

Some partners still need a legacy transform, such as a shell script that
reshapes a CSV file. `freightctl script-run` runs one operator-approved
script over one input file in a sealed container. The script's standard
output becomes the output file.

Think of a lab glovebox. The approved script goes in through one hatch and
the input file through another, and both are read-only. The only thing that
comes out is what the script prints. The box:

- has no network cable;
- has walls that cannot be written;
- runs the script as nobody, with every privilege removed;
- has a fixed amount of air: memory, CPU, processes and time.

If the script is not byte-for-byte the one an operator approved, the box is
never opened.

## The approval

The approval is a strict JSON document. Every right the script has is named
in it, and nothing is inherited from the host.

```json
{
  "schema_version": 1,
  "name": "upper-case-codes",
  "script_sha256": "<sha256 of the exact script bytes>",
  "image": "alpine@sha256:<digest>",
  "interpreter": "/bin/sh",
  "arguments": [],
  "approved_by": "ops lead",
  "reason": "normalize partner codes before routing",
  "capabilities": {"network": "none"},
  "limits": {"memory_mib": 32, "cpus": 0.5, "processes": 16, "timeout_seconds": 30,
             "scratch_mib": 4, "max_input_bytes": 1048576, "max_output_bytes": 1048576}
}
```

The parser refuses each of these:

- an image that is not pinned by digest;
- a relative interpreter, or one with `..`;
- any capability other than `"network": "none"`;
- unknown fields such as `privileged`;
- limits outside their bounds;
- arguments containing NUL.

Arguments are passed as an exact argument list and never through a shell
string.

## What the run enforces

| Right | How |
|---|---|
| Only the approved script | The script is read once and compared to `script_sha256` in constant time. The copied bytes are what runs, so a file swapped after the check cannot run. |
| Only the approved image | `docker image inspect` must find the image by digest, and the run uses `--pull never`. A registry can never change what runs. |
| No network | `--network none`: no routes and no addresses except loopback. |
| No writable filesystem | `--read-only` root, plus a size-limited `noexec,nosuid,nodev` `/tmp`. `/dev/shm` is capped at 1 MiB. The script and the input are bind-mounted read-only. Any umask works: freightctl lets nobody read these two copies, inside a folder only you can enter. |
| No identity or privilege | `--user 65534:65534` (nobody), `--cap-drop ALL` (empty bounding set) and `no-new-privileges`. No host environment is passed. |
| Bounded resources | Memory with no swap, CPUs, a process limit, open files, and a wall-clock timeout that kills the container. |
| Bounded output | Output is read up to `max_output_bytes`. More than that kills the container and discards the output. Error output is kept up to 4 KiB as diagnostics. |
| Output only on success | The output file is created exclusively, only when the state is `completed`. No partial output is ever written. |

The printed report binds what ran to what came out: the approval and its
SHA-256, the script SHA-256, the image digest, the input SHA-256 and size,
and the output SHA-256 and size. The command exits zero only for
`completed`. These are the states:

| State | Meaning |
|---|---|
| `completed` | Exit 0 within all limits. The output was written. |
| `failed` | Non-zero exit. Includes a shell that could not fork past the process limit. |
| `resource_exceeded` | Killed by the kernel, usually because of the memory limit. |
| `timed_out` | The timeout passed, and the container was killed. |
| `output_exceeded` | The script printed more than allowed, and the container was killed. |

## Imports cannot execute

Only `internal/isolation` may import `os/exec`. Raw process creation
(`os.StartProcess`, `syscall.Exec`, `ForkExec`) is refused in all product
code. Both rules are enforced by the architecture test. As a result:

- importers, migration plans, AI assistance and payload checks have no way to
  run a script they read;
- an imported script is data until an operator writes an approval for its
  exact bytes.

## Proof

`TestApprovedScriptsRunSealedInStockDocker` (build tag `isolationpeer`) runs
real containers from the local stock alpine image, addressed by digest. It
checks:

- a transform's output and its hash bindings;
- the inside of the box: uid, effective and bounding capabilities,
  NoNewPrivs, read-only root, bounded `/dev/shm`, read-only mounts,
  non-executable scratch space, no network, invisible host files, no host
  environment;
- a tampered script never runs;
- a memory bomb, a fork storm, a timeout, oversized output, a failing script
  and oversized input each publish nothing;
- an absent image is not pulled;
- no container is left behind.

`TestScriptRunCommandPublishesOnlyCompletedRuns` checks the built command's
exit status and output. Thirteen runner mutations were killed, one for each
isolation flag.

## Limits

- One input file and one output stream per run.
- `network: none` is the only capability: no allow-listed egress and no
  writable data paths.
- Approvals are files reviewed by an operator. They are not yet stored,
  versioned and approved in PostgreSQL.
- No workflow processing step, API or browser view runs scripts yet.
- The container runtime is the local Docker engine. There is no gVisor,
  Kata or seccomp profile beyond Docker's default.
