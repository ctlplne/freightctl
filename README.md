# freightctl

freightctl is a secure artifact exchange platform that lets agents, applications, people and systems send and receive artifacts under explicit permissions, with reliable delivery and traceable outcomes. It is a ctlplne product being built as an independent, free, self-hosted core. An artifact can be a document, dataset, generated output or software package; every participant can be a sender, a recipient, or both.

Managed file transfer supplies the transport, custody, processing and recovery foundation. The existing paid-incumbent workflow baseline remains required, alongside the planned bidirectional artifact exchanges. Private AI assistance for workflow creation, migration and operations uses the same governed services. The first compelling customer workflow and market wedge remain unselected. No complete baseline capability or customer journey is qualified.

Start with [GOAL.md](GOAL.md), [AGENTS.md](AGENTS.md), and [STATUS.md](STATUS.md).

Read the [artifact exchange plan](docs/product/artifact-exchange-plan.md) for the participant/artifact/endpoint/policy/record model, build order and engineering acceptance profiles. These are planned capabilities, not current runtime claims or a selected customer wedge.

Trust Control (`trstctl`) can supply identity and credentials through a planned optional provider integration; freightctl authorizes and executes each exchange. The trstctl feature suite stays outside freightctl, and core operation remains independent of it. Existing credential custody, certificate checks, encryption and safe key rotation remain required. See the [product boundary](GOAL.md#4-product-boundaries-and-studio-integration).

For the implemented local first tenant, partner and administrator path, see [first-run enrollment](docs/first-run.md). It includes protected setup plans, exact retry and browser sign-in; production installation and complete journeys remain unqualified. To try it in containers, see the [container image and evaluation deployment](docs/containers.md): four non-root containers with PostgreSQL behind the gateway edge, from one command.

For explicit tenant directory authority and ordinary browser/API/CLI enrollment of another partner, see [partner enrollment](docs/partner-enrollment.md). Complete partner onboarding and production activation remain required work.

For versioned partner contacts and exchange requirements with reviewed saves and private retry receipts, see [onboarding drafts](docs/partner-onboarding.md). Saved requirements remain drafts until the required testing, approval and activation mechanisms are implemented and qualified.

For recorded read-only SFTP tests of an exact saved requirement and registered receiver, see [onboarding connectivity](docs/onboarding-connectivity.md). Connectivity evidence remains separate from a file exchange and production approval.

For required scans, exact release and the selected real ClamAV runtime evidence, see [local scanning](docs/scanners.md). The scanner stays unloaded between explicit qualification runs; local inference remains off.

For the selected combined signed-file, genuine scanner, separate release and recipient-encrypted exchange with independent receiver/audit verification, see [signed/scanned exchange](docs/signed-scanned-exchange.md). Full customer journeys remain open.

For selected read-only recovery of original SFTP receipt evidence after trust rotation, see [receipt observations](docs/receipt-observations.md). [F035](docs/qualification/evidence/F035-independent-production-approvals.json) adds independent named-account production review and preserves every browser summary after correcting the original F033/F034 evidence gaps. See [independent approvals](docs/independent-approvals.md). The full verification replay remains pending at the owner’s request.

For an administrator rule requiring named-account consent for each exact outbound SFTP file across direct CLI, ordinary workflow, onboarding test and production paths, see [dispatch approvals](docs/outbound-dispatch-approvals.md). Configuration release approval and file dispatch approval are separate, cumulative checks.

For reviewed calendars, bounded published-file selection and restartable ordered outbound workflows, see [scheduled workflows](docs/scheduled-workflows.md). Activation, queueing and execution are separate decisions; ordinary file and dispatch approvals still apply.

For a protected SFTPGo Community export, see the [offline migration planner](docs/sftpgo-migration.md). Review its rule/action links and calendar fragments before drafting destination workflows. Before a cut-over or rollback, [pause and drain](docs/partner-automation.md) stops a partner's schedules from starting new work and counts what is still under way; freeze windows stop cut-overs during busy periods.

One [worker](docs/worker.md) carries out everything that the people of a workspace have approved, as soon as it is due: it follows their schedules, fetches what partners put out, and [sends files](docs/delivery-worker.md). It keeps trying for about a day while a partner's server is away, and looks up uncertain outcomes instead of sending twice.

Tenants name the servers their files go to and come from, by address or DNS name. Whoever runs the installation decides once which networks those servers may be in: see [where freightctl may connect](docs/networks.md).

Partners sign in over SFTP with [SSH keys](docs/ssh-keys.md), which they or an account manager add in the browser.

To try freightctl without real files, [seed safe sample data](docs/demo.md) into a folder of its own.

For a checksummed export of selected authorized revisions, see the [portable file bundle](docs/file-bundle.md).

For explicit read-only remote inputs with ready manifests, whole-batch custody, intake gates and separate downstream decisions, see [collection workflows](docs/collection-workflows.md). Repeated input claims remain bound to their original workflow revision; scheduled remote admission and full J03 remain open.

- Organization: [ctlplne](https://github.com/ctlplne)
- Repository: [ctlplne/freightctl](https://github.com/ctlplne/freightctl)
- Local workflow: commits on main; pushes and publication remain owner-controlled. See the [GitHub CI contract](docs/qualification/ci.md) and [off-machine qualification plan](docs/qualification/github-actions-plan.md).
- License: source-available under the [Business Source License 1.1](LICENSE), explained [in plain words](docs/license.md). Your organization may run freightctl in production for free and use it with its partners. Offering it to others as a hosted or managed service, or inside a competing product, needs a commercial license. Each version converts to the Mozilla Public License 2.0 four years after it is published. There is no release yet.
