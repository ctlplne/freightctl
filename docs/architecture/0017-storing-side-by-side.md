# Storing files side by side

Until December 2026 one lock in PostgreSQL let the whole server store one file at a time. It protected two things. The storage quota: whoever held it could add up every object, see that one more fits, and store it before anybody else did the same sum. And the storage check, which held it so that no upload could be between storing its bytes and recording them.

That was right for the first slice and wrong for a server that many tenants share. Think of a car park with one ticket machine, where the attendant walks past all the cars before each ticket. Every upload waited for every other one, whoever it belonged to, and the sum took longer with every file kept, so the store had a ceiling of 10,000 objects.

Two decisions replace it.

**A tally beside the objects keeps the quota.** One line in the private file `.freightctl-usage` says how many bytes and objects the store holds. A change to the directory and its line in the tally happen together, under an operating-system file lock that every freightctl process takes for that moment alone. Claiming room and making the file are one step, so two uploads can never both take the last place. The file lock ends with its process, so a crash cannot leave it closed. Room is claimed before a file exists and given back after it is gone, so a crash can leave the tally too high and never too low; a recount in the background corrects it. The tally is not a record of what was accepted. PostgreSQL alone is that, and the tally can be deleted at any time.

It is in a file and not in PostgreSQL for one reason: the thing it counts is the directory. A row in the database would commit or roll back with a transaction, while the file it speaks of stays, and a restored database would count another directory.

**A storage check looks at the disk first and at the records second.** An upload stores an object before it records it, and a deletion records what it does before it removes anything. In that order, an object that was there and has no record afterwards is either wrong or very fresh, and a record whose object was missing before it was read is wrong. So the check needs no lock. It reports an object without a record as `not_recorded_yet` for five minutes, longer than any request may take from storing to recording, and only then as an orphan.

What did not change: bytes are synced before they are recorded, each object has an identity of its own, acceptance is one PostgreSQL transaction, a partner's folders have their own lock for publication, and each kind of background work has its own few places. Storage without file locks has no tally. There the PostgreSQL lock still admits one file at a time and every upload adds the objects up, with the old ceiling of 10,000.
