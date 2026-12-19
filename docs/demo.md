# Try freightctl with safe sample data

To try freightctl you need files, and real business files do not belong in
a trial. `demo-seed` puts a small set of made-up files in one folder of a
workspace, like the furniture in a show home: it looks like the real thing,
belongs to nobody, and stays in the room set aside for it.

## What it puts there

| File | Kind | What it is |
| --- | --- | --- |
| `README.txt` | text | says the data is made up |
| `invoices/2026-12.csv` | CSV, 12 rows | invoices `DEMO-1001` to `DEMO-1012` |
| `orders/order-1001.json` | JSON | one order with two lines |
| `shipments/manifest-0001.xml` | XML | one shipment with two packages |
| `remittance/remit-2026-12.txt` | fixed width, 51 characters a line | six remittance lines |

Every company is invented (`Example Freight Co.`, `Sample Retail Ltd`,
`Demo Warehousing GmbH`, `Placeholder Imports SA`), every number starts
with `DEMO-`, and the files are byte for byte the same on every run. No
name, number or amount belongs to a real person or company.

## Seed them

Follow [the first-run guide](first-run.md) to make a workspace, then seed the
sample folder with the first administrator's credential (any account that
may write files will do):

```sh
umask 077
freightctl demo-seed --tenant "$tenant_id" --partner "$partner_id" \
  --token-file .private/first-admin.token --root /demo
```

The files go in through ordinary intake, exactly like an upload, so the
workspace's intake policy applies: with checks configured, they are held
until checked and released. The command prints each file's path, size,
SHA-256 and outcome. Running it again answers `already_seeded` for each
file and changes nothing. It never overwrites anything: if a sample's path
already holds other content, or `--root` is a file, it stops and names the
path, so choose another `--root`. It touches nothing outside `--root`.

Keep the sample data in its own workspace or folder, apart from real
exchanges, and remove it when you are done.

## A short tour

- **Browser.** Sign in as in the first-run guide and open **Files**: the
  `/demo` folder holds the samples. Download one, upload a copy to another
  folder, rename or move it, or create a share link for
  `invoices/2026-12.csv` and open it in a private window ([shares](shares.md)).
- **Stock clients.** Read a sample over HTTPS with curl
  ([api](api.md)), or over SFTP with OpenSSH `sftp` once `serve-sftp` is
  running ([SFTP login names](sftp-login-names.md)).
- **Checks.** Register an intake policy on the **Intake policy** tab
  ([intake](intake.md)), upload `invoices/2026-12.csv` again under a new
  name, and watch it be held on **Intake checks**, checked and released.
- **History.** Open **Audit history** to see each step recorded, with who
  did it and when ([audit history](protocols/audit-history.md)).

## Remove it

Delete the folder with its contents from the browser (**Files**, select
`/demo`, **Delete**), or with the ordinary namespace command for a whole
folder. Retention rules still apply to the stored bytes, as for any file
([retention](retention.md)).
