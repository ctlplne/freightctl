# License

You may read, change and run freightctl, in production too, for free. You may
not sell it on as a service or build a competing product with it. Four years
after a version is published, that version becomes open source.

Think of a tool that a workshop lends out. Use it for your own work, let your
customers use it at your counter, and pay somebody to set it up. Just don't
rent it out. After four years that tool belongs to everyone.

[LICENSE](../LICENSE) is the binding text: the Business Source License 1.1
with an Additional Use Grant, and the Mozilla Public License 2.0 that each
version converts to. Where this page and the LICENSE differ, the LICENSE wins.

| May I … | |
| --- | --- |
| run it in production for my organization and its affiliates? | Yes, whatever your size. There is no limit on users, partners, files or servers, and there is no license key. |
| give partners, customers and suppliers accounts, links, forms or agents on my deployment? | Yes. That is what freightctl is for. They need no license of their own. |
| have a consultant install, upgrade or migrate it for me? | Yes, as a piece of work with an end, after which only you administer it. |
| have a provider run it for me permanently? | The provider needs a commercial license, on your servers as well as on theirs. |
| offer file transfer, file exchange or file sharing to others as a service? | Not without a commercial license. |
| build it into a product that I sell? | Yes, unless that product is mainly about moving or sharing files or managing that. Say "Powered by freightctl" in its about screen or, if it has none, in its documentation. |
| show my own or a partner's name and logo? | Yes, with the [branding settings](branding.md) or beside freightctl's name. Do not remove that name where freightctl shows it. |
| change the code, test it, or pass it on? | Yes, always. Copies carry the same LICENSE. |

## Four years, version by version

Each version has its own date. A release published on 1 March 2027 becomes
available under the Mozilla Public License 2.0 on 1 March 2031, and the next
release four years after its own day. Code that is public in the repository
before a release contains it converts no later than four years after it first
became public under this license.

A published version keeps the grant it was published with. The grant can be
widened for it later, and it will not be narrowed or withdrawn.

## Why not call it open source?

Because it is not, until the four years are over: open source licenses allow
every use, also selling the software as a service. "Source-available" is the
accurate word for the time before.

## Other people's code

The directories in `third_party/` keep the licenses that lie beside the code
there. Libraries that are built into the program keep theirs. All texts are listed
in [THIRD_PARTY_NOTICES.txt](../THIRD_PARTY_NOTICES.txt) and, for the browser pages,
in [web/THIRD_PARTY_NOTICES.txt](../web/THIRD_PARTY_NOTICES.txt).

Every copy of the program carries them, together with its own license:

```sh
freightctl licenses
```

The container image also has them as files in `/usr/share/doc/freightctl`. A check
in CI fails when a library is added or updated and its text is missing, or when a
library comes with a license that nobody has looked at yet.

For another arrangement, contact certctl LLC, which holds the rights.
