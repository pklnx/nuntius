# Mail

How a server with the role edge receives mail, and how one with the role store keeps
it. How it works inside: architecture,
[section 3](../development/architecture.md#3-lookups-go-service-local-to-each-edge)
and [section 8](../development/architecture.md#8-dovecot-24-constraints).

## Receiving mail

Mail arrives on port 25 of `EDGE_IPV4` and `EDGE_IPV6`, for the domains and names that
Nuntius knows. Everything else is refused. Mail to other servers: [Before you send](#before-you-send).
Receiving needs no certificate, but get the [certificate](tls.md) first all the same: until
then some senders may try STARTTLS, get `454` and come later.

| What arrives | Answer to the other server |
|---|---|
| A name that does not exist, or a disabled mailbox | `550`: refused for good |
| An address of another server | `554`: refused for good, no relay |
| A recipient without a domain, or with a name or comment around the address | `501`: refused for good. `postmaster`: see below |
| Anything, while this server is not enrolled or a part of it is away, also [the filter](#the-filter) | `451`: put off; the other server tries again |
| A mail with a virus, or clear spam | `554`: refused for good, nobody gets it ([the filter](#the-filter)) |
| A mail with a few signs of spam, at the first try | `451`: put off; the other server tries again |
| A mail larger than 100 MiB (about 73 MB of attachments) | `552`: refused for good |
| Anything, while less than 8 GiB of the disk is free | `452`: put off |

- **`name+word@example.org` arrives at `name@example.org`**, for mailboxes and aliases.
  Nobody has to set it up. A login with `+word` does not work. A word with one of
  `( ) < > [ ] : ; @ \ , "`, a space, a dot at the end or two dots in a row is refused.
- One other server can have 10 connections at once, all together 40. More have to wait. It
  can open 60 in a minute; further ones get `421`, and it tries again.
- `postmaster` without a domain means `postmaster@` your mail name, such as
  `postmaster@mail.example.org`. It arrives if your mail name is itself one of your domains
  and has that address (or a catch-all). Otherwise it is refused with `554` or `550`.
- Create `postmaster@` as an alias in each of your domains: other servers write to it when
  something is wrong with your mail.

**Keep more than 8 GiB free.** Below that no new mail arrives, although all containers
look healthy. The log of `edge-postfix` then says `Insufficient system storage`.

### Mail that waits

If a mailbox is full or its store is away, the mail waits on the edge, in the volume
`postfix-spool`. Nuntius tries again after 5 minutes, later about every hour, for
**7 days**. Then the mail is deleted, and the log of `edge-postfix` says `status=expired`. Mail
to other servers waits in the same way. The sender [gets a notice](#failure-notices), but not
always: look at the queue when something was away.

**`./nuntius status` on control** shows for each server how much mail waits and since when, for
mailboxes here and for other servers, and whether the filter takes mail. For a server with the
role filter it also shows how old the virus signatures are, how many mails the filter has learned, and which
[block lists](#block-lists) are on. The numbers come once a
minute. `waits, not tried yet` also counts mail that is in line for its next try; when a server is
away for long, most of its mail is there. A line `warning:` tells you when you must do something:

| The warning says | What to do |
|---|---|
| `mail for mailboxes here waits for …` | It has waited for more than 5 days. Look at the queue with the commands below: the reason says whether the mailbox is full or its server was not reached, and the line under it names the mailbox. Repair that before the 7 days are over |
| `no mail gets out: there is no connection to … other servers` | No mail for other servers has found a connection for more than an hour. If the warning names several servers, the fault is most likely on your side: ask your provider to open port 25 for outgoing mail, and [load the firewall file](#load-the-firewall-file) of this version again. If it names one server, that one may just be away |
| `the filter gate is closed since …`, `the way to the filter gate is closed since …` or `the filter gate or the way to it is closed since …` | [When mail waits for the filter](#when-mail-waits-for-the-filter). If another server has a filter too, mail can still go through that one |
| `the waiting mail was last counted … ago` or `the waiting mail is not counted` | On that server: `docker compose ps edge-postfix`. It must be `healthy` |
| `the virus signatures are … old`, `the newest virus signatures do not load` or `filter-clamd does not say how old its virus signatures are` | [The virus signatures](#the-virus-signatures). Mail still arrives and is checked, but newer viruses may not be found. In the first day of a new filter there is no warning about the age: the signatures of the release are older, and the first new ones come within minutes |
| `the virus signatures are not known`, `filter-clamd last answered … ago`, `there are no numbers of filter-rspamd` or `the numbers of filter-rspamd are … old` | On that server: `docker compose ps filter-clamd filter-rspamd`. Both must be `healthy` |
| `filter-valkey does not answer since …` | On that server: `docker compose logs filter-valkey`. Until it answers, learned words do not count, and doubtful mail is not put off |
| `the block list … refuses the questions of this server` or `the block list … has not answered for more than an hour` | [When a list does not count](#when-a-list-does-not-count) |
| `no copies of refused mail come from the filter there now` | On that server: `docker compose logs agent`. The filter still refuses mail, but you find no [copy](#refused-mail) of it |
| `the last report is … old` or `no report about mail yet` | On that server: `docker compose logs agent` ([Agent](agent.md)) |

On the server with the role edge you see each mail:

```sh
docker compose exec edge-postfix postqueue -p          # all waiting mail, with size and reason
docker compose exec edge-postfix postqueue -f          # try all of it now
docker compose exec edge-postfix postqueue -i <ID>     # try one mail now
docker compose exec edge-postfix postsuper -d <ID>     # delete one mail for good
```

A `*` behind the ID means that Postfix is trying this mail now. After `postqueue -f` wait a
minute and look again: only then the list shows the new reasons.

**Do you switch an edge off for some days?** Run `docker compose stop edge-postfix` first. Then
Postfix does not start with the machine. Later run `docker compose start edge-postfix` about a
minute after everything else is healthy, the stores too. Without this, mail older than 7 days is
deleted in the first second after the start if its store is not ready yet.

The queue and the log of `edge-postfix` show the mailbox that a mail goes to, not the
alias or `name+word@` that the sender wrote. One mail to several names of a mailbox
arrives once.

Large mail in the queue needs space on the disk; the second column of `postqueue -p`
is the size in bytes.

If one store hangs (it accepts connections and does not answer), mail for the other
stores can be late too. If its server is just off, they hardly notice.

## The filter

Every mail that comes in goes through the filter before a mailbox gets it: from other servers
(port 25), and from your own users (465 and 587), also from one colleague to the next. ClamAV
looks for viruses, and olefy opens Office files. Mail from outside is also checked for signs of
spam. So **one server must have the role filter, and
while it is away, no mail arrives and nobody can send**. There is no setting that lets mail
pass unchecked. Mail that the server had accepted before is still delivered, and people can still read
their mail.

| What the filter finds | What happens |
|---|---|
| Nothing | The mail arrives |
| A virus | The mail is refused: `554 5.7.1 this mail contains a virus`. The server or mail program of the sender shows that |
| One of your users sends with a `From` line of another domain | The mail is refused: `554 5.7.1 the From line must hold one address of the domain of the sender` ([below](#mail-from-your-own-users)) |
| One of your users sends a mail that has the line `To`, `Cc`, `Subject` or `Message-ID` twice | The mail is refused: `554 5.7.1 the mail must not have the same header line twice: To`, with the name of the line ([below](#mail-from-your-own-users)) |
| It is clearly spam (15 points or more) | The mail is refused: `554 5.7.1 this mail looks like spam`. Usually there is [a copy](#refused-mail) |
| It could be spam, or a sender uses one of your addresses without proof | The mail arrives in [the folder Junk](#the-folder-junk). The line `X-Nuntius-Reason` in its header says why |
| It has a few signs of spam, too few for the folder Junk | The first try is put off: `451 4.7.1 please try again in 5 minutes`. Other servers try again by themselves, and then the mail arrives. On another day the same can happen again. A device or a program that does not try again loses the mail: let it [send with a login](#devices-and-services-that-send-as-you) |
| The mail goes to [an alias with a target outside](#mail-that-is-forwarded-to-other-servers), and it could be spam, holds a program file, uses one of your addresses without proof, or nothing confirms its sender | The mail is refused: `554 5.7.1 not forwarded to another server:` and the reason. Usually there is [a copy](#refused-mail) |
| It cannot check the mail now | The mail waits at the sender: `451`, for example `451 4.7.1 this mail could not be checked, try again later` |
| It cannot look into all of the mail | The mail arrives, with a line in its header (below) |

**`X-Nuntius-Scan: incomplete (…)`** in the header of a mail means: a part of it was not
checked. In the brackets is the reason: `encrypted file`, `damaged file`, `above a limit`,
`time limit`, `Office file with an error` or `too many parts`. An encrypted archive or a
document with a password is the usual case. Mail programs show this line only in the view of all headers
or of the source.

- **A mail without this line is not proven to be safe.** ClamAV finds only what it knows. In
  archives inside archives and in very large files it does not always look to the end. Macros
  in Office files are no reason to refuse a mail.
- **`X-Nuntius-Stay: …`** is another line of the filter. It says why the mail must not go on to
  another server. For a mail in a mailbox here it has no meaning, and much ordinary mail has it.
- **Virus signatures** are fetched from ClamAV's server 12 times a day. If a new set is damaged,
  the last good one stays in use. `./nuntius status` on control shows how old they are, and warns when
  they are [older than three days](#the-virus-signatures).
- **Much ordinary spam still arrives in the inbox until you have taught the filter about 200 spam
  mails.** Before that it looks only at the sender, the form of the mail, its links and its files.
  It learns spam only from you: [teach the filter](#teach-the-filter).
- **The filter asks no block list unless you switch one on.** They find more spam, but their providers
  then learn something about your mail: [block lists](#block-lists).
- **Mail of your own users is checked for viruses, not for spam. It teaches the filter what normal
  mail is**, by itself: [what is stored](#what-the-filter-learns-from-your-users).
- **The filter asks the DNS for the domain of every sender from outside**, for its mail servers, for
  the domains that signed the mail, and for the name of the address that the mail comes from. For a
  notice without a sender it asks for the name with which the other server greets. The name
  servers of these can see that a mail has arrived, but not who gets it.
- A large mail with many files can take up to three minutes until the sender gets the answer.
- **The filter reads every mail in plain text.** For the time of the check ClamAV also keeps
  it in temporary files on the disk of that server, so encrypt that disk too. If ClamAV is
  killed during a check, they are deleted when it starts again. The log
  of `filter-rspamd` has the message ID, sender, recipients and login name of each mail, the IP
  address that it came from, and the name of a virus. It does not have the text or the subject.
- **What leaves the server:** the filter asks ClamAV's server for new signatures. That server sees
  your server's address, the version of ClamAV, the kind of system, and a random number by which
  it can recognise the installation. It learns nothing about your mail. The questions to the DNS are
  above, and [block lists](#block-lists) get questions only if you switch them on.

### Teach the filter

The filter learns the words of spam and of normal mail. It uses them only when it knows **at least
200 mails of each kind**. Normal mail comes from [your users](#what-the-filter-learns-from-your-users)
by itself. **Spam comes only from you: if you teach none, it stays as it is, and much spam arrives.**

Save the mail as a file. Most programs do that with "Save as", and the name ends in `.eml`. Then,
on the server with the role filter:

```sh
docker compose exec -T filter-rspamd nuntius-teach spam < mail.eml
docker compose exec -T filter-rspamd nuntius-teach normal < mail.eml
```

It answers `learned as spam` or `learned as normal`. The second command also corrects the first. All
files of a folder, here `spam`:

```sh
for mail in spam/*.eml; do
  docker compose exec -T filter-rspamd nuntius-teach spam < "$mail" || echo "not learned: $mail"
done
```

- **Outlook for Windows often saves `.msg`. That does not work**, and the command says so. Save the
  mail in another program, for example in Thunderbird.
- A mail may have at most 5 MiB, and it needs some words: one that is only a picture teaches nothing.
  Neither does one with far more text than ordinary mail. Of a long mail about the first 1,000 words count.
- **Teach again from time to time.** What the filter has learned ends 100 days after the first time, also
  if you teach the same mail again before.
- Teach normal mail too if it lands in Junk by mistake.
- Learned words alone can put a mail into Junk, or keep it out. Together with other signs they can
  also refuse it (`554`). Then there is [a copy](#refused-mail).
- Moving a mail into the folder Junk or out of it teaches nothing. Neither does `quarantine release`.

#### What the filter learns from your users

**Mail that your users send with a login teaches the filter what normal mail is.** Tell them, as part
of what you say about their data.

- **What is stored:** numbers for groups of words, and how often each group was in spam and in normal
  mail. The words are the words of the subject and the text. A name or an address that somebody
  writes there counts as words too. Not used are the lines with the sender and the recipients,
  attached files and their names, links, and the time. Also stored is a number for each learned
  mail, so that it does not count twice. Somebody who has these data cannot read a mail in them,
  but can test whether certain words were learned.
- **For how long:** at most 100 days after a group of words was learned for the first time. While the
  filter is off, nothing is deleted; that happens when it starts again. If you switch it off for good,
  delete the data with the commands below.
- **For whom:** all mailboxes share what was learned.
- **Which mail:** only mail to somebody at another server that was checked as a whole and in which
  nothing was found. At most 10 mails of one mailbox in a day, and of each mail about 1,000 words,
  so that one stolen password cannot shape the filter. And no more normal mail once there is twice
  as much of it as spam and 200 more, or once the memory for it is more than half full. So what
  you taught always has room.
- **What is counted:** how many mails of each mailbox were used for this, up to 10. The count is
  deleted after a day.
- **Where:** in the volume `filter-valkey-data` on the server with the role filter. The backup of the
  database does not have it. If it is lost, the filter begins to learn again.

The same place has a number for each doubtful mail, made from sender, recipients and the network it
came from. It is deleted after a day.

**To delete all of it:**

```sh
docker compose rm --stop --force filter-valkey
docker volume rm nuntius_filter-valkey-data
docker compose up -d --no-build
```

**If `filter-valkey` is away, mail goes on.** Learned words then do not count, and doubtful mail is
not put off. All other checks go on. The log of `filter-rspamd` has `no answer of Valkey`.

### Block lists

A block list is a public list of addresses that send spam, or of domains that stand in spam. The
filter can ask three of them. **All are off**, because their providers learn something about your mail.

| Name | What it knows | What its provider learns from each mail from outside |
|---|---|---|
| `spamhaus` | Servers that send spam, private connections that should not send mail themselves, and domains in spam | The address of the server that the mail comes from, the domain of each link, and the domain of each valid signature (DKIM), which is often that of the sender |
| `surbl` | Domains in spam | The domain of each link |
| `mailspike` | Servers that send spam | The address of the server that the mail comes from |

- **This holds for all mail from outside, not only for spam.** So a provider can see which mail servers write
  to you, roughly when and how often, and which websites the links in your mail lead to. It also sees the
  address of your server.
- **What a link is:** in the text of the mail, or of a text or mail attached to it, each address that begins with
  `http://`, `https://` or `www.`; in HTML also the target of each link that begins so.
- **Of a link it gets only the registered domain:** `example.com` for `https://www.example.com/a/b?c=d`. At
  services where each customer has a name of their own, such as `name.github.io`, that is the whole
  name, so it can be the name of a person.
- **It does not see** the addresses of the sender and the recipients, the subject and the names in it, the
  other text, words that only look like a domain (`readme.md`), an address inside another link, or pictures.
- **Nobody is asked about** mail that your users send, your own domains, private addresses, and the address
  of [a device that you trust](#devices-and-services-that-send-as-you). Of one mail a list gets at most 20 domains.
- The questions are names in the DNS. They are not encrypted, so your internet provider can read them too.
- Tell your users about it if you have to tell them who gets data about their mail.

**Check the terms before you switch a list on.** Not everybody may use each list free of charge, and terms change.
This is what the providers wrote on 31 December 2026:

| Name | Who runs it | Free of charge for |
|---|---|---|
| `spamhaus` | The Spamhaus Project SLU, Andorra | Small and medium organisations that use it for no commercial purpose. Companies, providers and services that filter spam for others need the paid service. Spamhaus can end the access without notice. [Terms](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/) |
| `surbl` | SURBL BV | Individuals, small non-profit organisations, and small businesses and organisations with fewer than 1,000 users or 250,000 messages a day. Not for those who filter mail for others or sell it in a product. [Terms](https://surbl.org/usage-policy) |
| `mailspike` | Mailspike Technologies | Not known: [its website](https://mailspike.io/) has no terms for this use, and does not say what the answers mean. Ask there first |

Nuntius asks only the free service of each list. It cannot use a paid one yet.

To switch lists on, write their names into `.env` on the server with the role filter, with spaces
between them, and start the filter again:

```sh
FILTER_BLOCKLISTS=spamhaus mailspike
```

```sh
docker compose up -d --no-build
```

An empty line `FILTER_BLOCKLISTS=` switches all off again. With a name that does not exist
`filter-rspamd` does not start, and mail waits; its log says which names there are. `./nuntius status` on
control shows which lists are on.

**A hit gives points, and alone it does not refuse a mail.** A mail from a listed server, or with a listed
domain, is put off once like other doubtful mail. A listed server and a listed domain together put it into
the folder Junk. To an alias with a target outside such a mail
[is refused](#mail-that-is-forwarded-to-other-servers). With other signs of spam a hit can also refuse
the mail (`554`); then there is [a copy](#refused-mail).

#### When a list does not count

If a list refuses your questions or does not answer, its points are missing. **No mail is refused for
that**, and at most it takes about 10 seconds longer. The filter then leaves the list alone, for an hour
after a refusal and for a minute after two questions without an answer, and tries again by itself.

`./nuntius status` warns about a refusal at once and about silence after an hour. The log says it too:

```sh
docker compose logs --since 24h filter-rspamd | grep 'the block list'
```

- **`refuses the questions`:** the provider does not answer your server, for example because it asks too
  much. Look at the provider's website, or take the name out of `FILTER_BLOCKLISTS`.
- **`no answer`:** most often the provider or your way to the internet has a fault. If only one list is
  silent and it stays so, take its name out.

**A list can also suddenly list everything**, for example when its provider gives it up. Then much normal mail
comes late or lands in the folder Junk, and `./nuntius status` shows nothing: take the name of the list out of
`FILTER_BLOCKLISTS`. The log names the list at each hit:

```sh
docker compose logs --since 24h filter-rspamd | grep -E 'nuntius: (spamhaus|surbl|mailspike): '
```

### The virus signatures

`filter-freshclam` fetches them, and `filter-clamd` uses new ones within a few minutes. Mail
goes on meanwhile. Both commands are for the server with the role filter:

```sh
docker compose exec filter-clamd clamdscan --config-file=/etc/nuntius/clamd.conf --version
docker compose logs --since 48h filter-freshclam filter-clamd | grep WARN
```

The first shows the number and the date of the signatures in use, for example
`ClamAV 1.4.7/28196/Sun Nov 29 …`. `./nuntius status` on control shows them too. ClamAV brings out new ones on most days. The second shows
what went wrong. One failed check is no problem: the next is two hours later. If the date is
older than three days, read the whole log of `filter-freshclam`. Usually the server cannot
reach port 443 of `database.clamav.net`, or its disk is full. Mail still arrives and is checked,
but new viruses can pass.

A restart of the container does not bring a check earlier, because ClamAV blocks servers that
ask too often. After a repair, wait for the next check and look at the log again. If ClamAV has
refused your server, the next check is a day later. A refusal can also mean that this version of
ClamAV is no longer supported: then update Nuntius.

**Back to the signatures of the release.** This is for the rare case that `filter-clamd` ends
again and again with new signatures, so that mail waits:

```sh
docker compose rm --stop --force filter-freshclam filter-clamd
docker volume rm nuntius_clamav-signatures nuntius_clamav-kept
docker compose run --rm --no-deps --entrypoint touch filter-freshclam -d "1 day" /var/lib/clamav/.next-check
docker compose up -d --no-build
```

After a day the filter fetches new ones again by itself.

### Mail from your own users

Mail that comes in on 465 or 587 with a login gets two more checks:

- **The `From` line that people see must hold exactly one address, of the same domain as the sender
  address** that the mail program gives to the server. Another name before the `@` is allowed.
  Otherwise the mail is refused with the `554` above. An address in an unusual form is refused
  too, for example with quotes or spaces in the address itself. Brackets such as `[Shop]` are
  allowed, but not together with an `@` in the name.
  - **"Redirect" in a mail program is refused.** It sends a mail on and keeps the first author in
    `From`. "Forward" works.
  - **Some programs send a mail without a sender address**, for example a receipt that a mail was
    read. Then `From` must have the domain of the login or an alias domain of it.
- **The mail is signed with the DKIM key of that domain**, if the domain has one that is active,
  also while sending is still off. If a domain that sends has no key, its mail waits (`451`) and never goes out
  without a signature. The log of `filter-rspamd` then says `there is no DKIM key for` and the
  domain.
- **A mail that is signed must not have the line `To`, `Cc`, `Subject` or `Message-ID` twice**:
  nobody could verify its signature. Usual mail programs write each once. A script or a device
  that writes one `To` line for each recipient gets `554`. It must put all addresses into
  one line, with commas between them.

A new key is used some seconds after the server has got it from control.

### Mail from outside whose sender is not confirmed

Everybody can write any sender address on a mail. The filter asks the DNS of the sender's domain
whether the mail is really from there. One of these is enough: SPF allows the server that brought the mail,
the mail has a valid DKIM signature of that domain or of one above it, or it comes from
[a trusted sender](#devices-and-services-that-send-as-you) of that domain. A domain above is `example.net` for a sender such as `www@web1.example.net`; many
web servers send like that. An SPF record that cannot be read to its end, or that allows every server,
confirms nothing.

**If nothing confirms the sender, the mail still arrives in a mailbox here, but without its sender
address.** To an alias with a target outside it is refused.

- The header `Return-Path` is empty, and the old address is in **`X-Nuntius-Sender`**. The
  `From` line that people see does not change.
- So nobody writes a notice to an address that perhaps has nothing to do with the mail. That
  also means: if such a mail cannot be delivered for 7 days, it ends **without telling anybody**.
  Only the log of `edge-postfix` shows it, with `from=<>` and `status=expired`. The log of `filter-rspamd` has the old
  address.
- `X-Nuntius-Sender` comes only from the filter. A header of that name from outside is removed.
- A mail without this header is not proven to be genuine: SPF and DKIM say something about the
  sender address of the servers, not about the `From` line.

If the DNS of the sender's domain does not work, the sender is not confirmed. Mail waits (`451`)
only in three cases:

- The mail goes to an alias with a target outside, and the DNS does not answer about the sender's
  domain or about your own domain that the mail uses.
- The mail goes to such an alias, and the filter does not know the name of your mail server yet. The
  log of `filter-rspamd` then says so. It gets the name from control.
- The filter's own DNS server does not answer. The log of `filter-rspamd` then says
  `our resolver does not answer`; check that the filter's server reaches port 53 of other servers.

**If suddenly almost every mail has `X-Nuntius-Sender`, check port 53 too.** The filter's DNS server
keeps its last good answers for up to a day, so at first the mail does not wait.

### Devices and services that send as you

A scanner, a shop or a newsletter service often sends with one of your addresses. **Mail from
outside that has one of your addresses as its sender or in its `From` line needs a proof.
Without one it goes into the folder Junk**, and to an alias with a target outside it is refused.
Your addresses are those of your domains and alias domains, of the mail server's name, and of the
domain above that name. For mail to an alias with a target outside, every other name in your
registered domain counts too: with `mail.example.org` also `shop.example.org`. For such a name only
SPF or DKIM of exactly that name is a proof.

For your addresses one of these is enough, the first is the best:

1. **The device logs in** with a mailbox, on port 465 or 587, as a mail program does.
2. **DKIM of your domain:** the service signs its mail for your domain and tells you what to enter
   in your DNS. **SPF of your domain** is enough only if the service also uses an address of your
   domain as the sender (`Return-Path`), and many use one of their own. If a service that many
   customers share is in your SPF record (`include:`), the mail of its other customers passes too.
3. **A trusted sender**, for a device that can do neither. On the server with control:

   ```sh
   ./nuntius trusted-sender add example.org 192.0.2.7
   ./nuntius trusted-sender list
   ```

   From then on everybody who sends from this address can write as any address of that domain. So
   **enter only an address that is yours alone**, never that of a shared web server: other customers
   send from it too. Viruses, program files and links are still checked.

To see what went into Junk and why, on the server with the role filter:

```sh
docker compose logs --since 24h filter-rspamd | grep -E 'points:|into the folder Junk'
```

The line with `points:` has the signs that were found. Both lines of a mail have the same id in
angle brackets.

Mail of a domain that asks for refusal (DMARC `reject`) and reaches you through a forward without a
signature lands in Junk.

A `From` line with your address as the name, without quotes, goes into Junk too, for example
`anna@example.org <shop@example.net>`: programs read such a line in different ways.

**Mailing lists:** when one of your users writes to a list outside, the list sends the mail back to
you with the address of your user. If the list changes the mail, for example its subject, your DKIM
signature no longer fits, and the mail lands in Junk. Many lists can put their own address into
`From`; ask the operator of the list for that. Do not enter the list as a trusted sender: then
everybody who writes to the list could use your addresses.

### When mail waits for the filter

Senders see `451`, and mail programs on 465 and 587 an error (`454`) when they log in. The
password is not the reason. Mail from outside is not lost: other servers try again, most of
them for some days. A mail program keeps the mail that it could not send.

1. On control: `./nuntius server list`. If it warns `no server that has joined has the role
   filter …, so mail waits`, run the two commands that it names.
2. On the server with the role filter:

   ```sh
   docker compose ps filter-gate filter-rspamd filter-clamd filter-olefy
   docker compose logs filter-gate | grep -E 'listening"? listener=milter' | tail -n 1
   ```

   All four must be `healthy`. If the table is empty, `COMPOSE_PROFILES` in `.env` does not name
   `filter`, or somebody stopped the filter: correct that and run `docker compose up -d
   --no-build`.

   `filter-gate` sends a test virus through the filter every 30 seconds and lets mail in only while
   that is refused. It also needs a certificate. It writes this line only when its port for mail opens
   or closes, so the last one counts, also an old one: `msg=listening listener=milter` is good. No
   line, or `msg="stopped listening" listener=milter`: no mail passes. Is there no line, but the log
   has `mail may pass`? Then the gate waits for its certificate: look at `docker compose logs agent`.

   If `filter-gate` is not healthy and the other three are, read the log of `filter-rspamd`. After a
   start ClamAV first loads its signatures, which can take a minute. If `filter-clamd` starts again and again, go
   [back to the signatures of the release](#the-virus-signatures). If only `filter-olefy` is
   away, only mails with Office files wait.
3. On the edge: `docker compose logs --since 10m edge-gate`. A line `mail waits: …` names the reason
   on this side, for example an expired certificate.
4. **If all containers are healthy and the last line is the good one**, the filter itself has a
   reason. This shows it for each mail:

   ```sh
   docker compose logs --since 1h filter-rspamd | grep 'not checked:'
   ```

   | The line has | What to do |
   |---|---|
   | `there is no DKIM key for` and a domain | On control: `./nuntius dkim show <domain>`. No active key: make one and activate it, steps 1 and 2 [here](#after-the-theft-of-a-key). There is one: the server has not got it yet, as in the next line |
   | `filter.json was not read yet` | The server has no data from control. Look at `./nuntius server list` and at `docker compose logs agent` on this server. Also look for `filter.json is not used` in the log of `filter-rspamd`: it names the reason. If it names the DKIM key of a domain, make a new key for that domain, steps 1 to 3 [here](#after-the-theft-of-a-key) |
   | `filter.json cannot be used` | As in the line before. rspamd has started with a file that it cannot use, so **mail from outside waits too** until there is a good one |
   | `no signature could be made for` and a domain | `docker compose restart filter-rspamd`. If the line comes again, make a new key, steps 1 to 3 [here](#after-the-theft-of-a-key) |
   | `our resolver does not answer` | The server must reach port 53 of other servers, over UDP and TCP. Check its firewall and its provider's |

   With the first two and the fourth only your users cannot send, and mail from outside still arrives.
5. After a repair nothing else is needed. The next try of the other servers brings the mail.

Look at `docker compose ps` and not at control for this: **control hears about a broken filter
only about two minutes later**.

## Load the firewall file

`deploy/edge/egress.nft` is a set of firewall rules for a server with the role edge. It
does two things that Docker cannot do:

- **Only two containers get out, each on one port:** Postfix to port 25 of other mail
  servers, and the resolver `edge-unbound` to port 53 of name servers. Edge Dovecot and the
  ACME responder may only answer. So somebody who takes over one of these containers does not
  reach this host, your local network or the metadata service of a cloud provider, which can
  hold credentials.
- **One address gets only a part of the connections:** 250 on port 993, 60 on 995 and 12 on
  each of 25, 465 and 587. For IPv6 one /64 counts as one address. A further connection is
  refused at once. 250 is enough for an office of 50 people behind one address, with 4
  or 5 connections for each mail program.

It is recommended, not required, and Nuntius cannot check whether it is loaded.
**Without it neither holds:** a single computer that opens about 1,500 connections
can keep everybody else from reading mail, as long as it goes on, and a taken-over
container reaches everything above.

You need `nft` (package `nftables`), also when Docker itself uses iptables. Control and the
filter have files of their own, and each works alone. With the role control load
[control's file](tls.md#limit-controls-way-out) too, with the role filter
[the filter's](#the-firewall-file-of-the-filter).

**Does your provider block port 25 or 53?** Many block port 25 on the way out, and open it
only when you ask. Then no mail to other servers gets out.
Some allow port 53 only to their own name server. Then Nuntius cannot look up other servers,
because it asks their name servers itself, and there is no setting for another way. The
[check](#check-the-firewall-file) below shows both. No file on this server can change it: ask
your provider before you move your mail here.

- **New installation:** do [the check of the networks](#check-the-networks-first), then
  [set the source check](#set-the-source-check) and [install the file](#install-the-firewall-file).
- **The server runs 0.2.0:** [update it](#update-from-020).

### Check the networks first

Before the first start of a new installation, and before the update of a server **with the role
filter** from 0.2.0, which brings networks 10 and 11. An update without the role filter needs no
check.

Docker says nothing if one of these networks is already in use on this server, for example
by a VPN. It takes the addresses over, and the server can lose that network, **perhaps with
your own access to it**. In the folder with your `.env`:

```sh
new="1 2 3 4 5 6 7 8 9 10 11"     # for the update from 0.2.0: new="10 11"
net4=$(sed -n 's/^NUNTIUS_SUBNET4=//p' .env); net6=$(sed -n 's/^NUNTIUS_SUBNET6=//p' .env)
ip route show default; ip -6 route show default
for n in $new; do
  ip route get "${net4:-172.29}.$n.53"
  ip -6 route get "${net6:-fd7c:3b9e:5a21}:$n::53"
done
ip -br link show type bridge
```

- **Each address must go the way of your default route:** the same `via` and the same `dev`
  as in the first lines. Some servers have no `via` there; then only `dev` counts. For IPv6
  `Network is unreachable` is good too: this server has no IPv6.

  **Anything else: stop here, and do not run `docker compose up`.** The network belongs to
  something on this server. In a new installation choose another `NUNTIUS_SUBNET4` or
  `NUNTIUS_SUBNET6` in `.env` and check again. A server that has joined must keep its
  `NUNTIUS_SUBNET4` ([agent](agent.md)): there, free the network first.
- **The last command must not show the name of a new bridge:** `nuntius-edge`,
  `nuntius-egress` and `nuntius-filter` for a new installation, only `nuntius-filter` for the
  update.

  **If it does: stop here too.** Another installation on this server has that name, and
  `docker compose up` would end with `networks have same bridge name`. Give this one a name of
  its own in its `.env`, at most 15 characters: `NUNTIUS_EDGE_BRIDGE`, `NUNTIUS_EGRESS_BRIDGE`
  or `NUNTIUS_FILTER_BRIDGE`. An `.env` from 0.2.0 has no line `NUNTIUS_FILTER_BRIDGE`; add
  it, for example `NUNTIUS_FILTER_BRIDGE=nuntius-filter2`.

### Set the source check

The firewall file sees only the network that faces the Internet. Edge Dovecot is also on a
private one. If the kernel does not check where packets come from (`rp_filter` 0, for example on
Debian 12), somebody who takes over Dovecot can reach UDP services of this host through it, such
as a name server.

```sh
sudo sysctl net.ipv4.conf.default.rp_filter
```

`1` or `2` is good, change nothing. With `0`, before Docker creates the networks:

```sh
echo 'net.ipv4.conf.default.rp_filter=2' | sudo tee /etc/sysctl.d/90-nuntius.conf
sudo sysctl -p /etc/sysctl.d/90-nuntius.conf
```

It stays after a restart of the server, but holds only for networks that are made later.
**On a server where Nuntius already runs**, look at the private networks that exist:

```sh
for n in $(docker network ls -q --filter label=com.docker.compose.project=nuntius); do
  [ ! -e /proc/sys/net/ipv4/conf/br-$n ] || sudo sysctl net.ipv4.conf.br-$n.rp_filter
done
```

It must print a line for each private network, with `1` or `2`. No line at all: your project has another name than
`nuntius` (`docker compose ls`). For lines with `0`, run this. It changes only these networks, so
your own access and the connections of mail programs go on, and nothing has to restart:

```sh
for n in $(docker network ls -q --filter label=com.docker.compose.project=nuntius); do
  [ ! -e /proc/sys/net/ipv4/conf/br-$n ] || sudo sysctl -w net.ipv4.conf.br-$n.rp_filter=2
done
```

Do not set `net.ipv4.conf.all.rp_filter`: it changes every network of the server.

### Install the firewall file

1. Copy the file, because an upgrade replaces the one in `deploy/`:

   ```sh
   sudo install -m 0644 deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft
   ```

2. Compare the `define` lines of the copy with your `.env`:

   ```sh
   grep '^define' /etc/nuntius-edge-firewall.nft
   grep -E '^NUNTIUS_(EDGE_BRIDGE|SUBNET4|SUBNET6)=' .env
   ```

   If you have changed one of the three in `.env`, change it in the copy too. With another name
   of the bridge the file does **nothing**; with other addresses **no mail to other servers and
   no question to a name server gets out**. Leave the two `_mac` lines as they are.
3. If your local network has public addresses, add them to `blocked4` or `blocked6` in the
   copy. The private ranges are in it already.
4. Load it at every start of the host, before Docker. Write
   `/etc/systemd/system/nuntius-edge-firewall.service`:

   ```ini
   [Unit]
   Description=Firewall rules for Nuntius's edge role
   After=nftables.service
   PartOf=nftables.service
   ReloadPropagatedFrom=nftables.service
   Before=docker.service

   [Service]
   Type=oneshot
   RemainAfterExit=yes
   ExecStart=/usr/sbin/nft -f /etc/nuntius-edge-firewall.nft
   ExecReload=/usr/sbin/nft -f /etc/nuntius-edge-firewall.nft

   [Install]
   WantedBy=multi-user.target
   ```

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now nuntius-edge-firewall.service
   systemctl status nuntius-edge-firewall.service
   ```

   The status must say "active". If the unit fails, **Docker starts all the same and nothing
   is limited**. So look at it after every edit.
5. With the role filter, install [the filter's file](#the-firewall-file-of-the-filter) too.
6. When the containers run, [check it](#check-the-firewall-file).

The containers can go on running, and no mail program loses its connection. Connections
from before are not counted, so an address can have that many more until they end. The
same is true each time you load the file again.

### Update from 0.2.0

The file of 0.2.0 lets nothing out. With it the server goes on receiving mail, but could
not send any to other servers. With 0.3.0 the filter gets a way out too, and only its own
file limits it. So put both files in place **before** `docker compose up`:

**A program that writes a foreign address into `From` now gets `554`**, for example a scanner or a
shop that logs in with one of your mailboxes. That is also so for mail between your own
users. Before the update, set such programs to an address of the domain that they send as:
[mail from your own users](#mail-from-your-own-users).

**Do devices or services send as one of your addresses without a login?** From 0.3.0 on their mail
lands in the folder Junk. Give them a login or enter them in step 9:
[devices and services that send as you](#devices-and-services-that-send-as-you).

From 0.3.0 on **every mail goes through [the filter](#the-filter), and without one all mail
waits**. So one server needs the role filter, and control must know it: that is step 9. If you
have several servers, begin with [their order](agent.md#update-of-several-servers). Steps 8 and 9
are then only for the server with control, and steps 7 and 12 only for a server with the role edge.
Of the two lines in step 11, the one with `listener=milter` comes on the server with the role filter and the
other one on each edge.
**Run `./nuntius` only on the server with control:** on another one it starts a second database
and a second control.

1. **Which server gets the role filter?** If you have one server, it is this one. The role needs
   about 5 GiB of memory; a server with all roles has 12 GiB. On that server
   `COMPOSE_PROFILES` in `.env` must name `filter`, as in the `.env.example` of 0.2.0; if not, add
   it. Then [check networks 10 and 11 and the name of the new bridge](#check-the-networks-first) there.

   **Can the server with the filter reach other name servers on port 53,** over UDP and TCP? Some providers allow
   only their own. 0.2.0 received mail without it; from 0.3.0 on mail from outside waits. This asks
   a root name server over TCP and must print `result 0`:

   ```sh
   timeout 5 bash -c '</dev/tcp/198.41.0.4/53'; echo "result $?"
   ```

   **Is there enough room on the disk?** `df -h /var/lib/docker /var/lib/containerd` must show
   at least 15 GB free in each line, on each server: about 3 GB for the new images, up to 2 GB for
   refused mail on the one with control, and below 8 GiB no mail arrives.
2. **Before you unpack the new release**, look for your own changes in the old copy:

   ```sh
   diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft
   ```

   No output: there are none. Otherwise write them down. `No such file`: you never loaded
   it, so in step 4 [install it](#install-the-firewall-file) as on a new server.

   Already unpacked? Then the output also shows everything that is new. Take the old file out
   of the bundle of 0.2.0 and compare with that one:

   ```sh
   tar -xzOf ../nuntius-0.2.0.tar.gz nuntius/deploy/edge/egress.nft |
     diff - /etc/nuntius-edge-firewall.nft
   ```

   Did this server run 0.3.0 before, and did you go back? Then compare after unpacking, with the new
   `deploy/edge/egress.nft`.
3. **Back up the database**, on the server with control, in the directory `nuntius`. Without this
   file there is no way back to 0.2.0:

   ```sh
   (umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.2.0.dump)
   docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.2.0.dump
   ```

   The second command reads the whole file again. Both must print nothing; if one prints an error,
   do not go on. Keep a copy on another machine.

   If you have no export of the keys yet, make one now, and move both files away from this server,
   each to another place:

   ```sh
   (umask 077; openssl rand -base64 32 > passphrase)
   (umask 077; ./nuntius secrets export < passphrase > nuntius-export)
   ```

   Then unpack the new release and run `docker compose pull`, as its `README.txt` says.
4. Copy the new file over the old one and put your own changes in again:

   ```sh
   sudo install -m 0644 deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft
   grep '^define' /etc/nuntius-edge-firewall.nft
   grep -E '^NUNTIUS_(EDGE_BRIDGE|SUBNET4|SUBNET6)=' .env
   ```

   The addresses in the `define` lines are new. If you have changed `NUNTIUS_SUBNET4` or
   `NUNTIUS_SUBNET6` in `.env`, change them here too.
5. Test the file and load it. The first command must print nothing:

   ```sh
   sudo nft -c -f /etc/nuntius-edge-firewall.nft
   sudo systemctl restart nuntius-edge-firewall
   systemctl status nuntius-edge-firewall
   ```

   No mail program loses its connection.
6. [Set the source check](#set-the-source-check), and with the role filter install
   [the filter's file](#the-firewall-file-of-the-filter).
7. **Look at the mail that waits**, while 0.2.0 still runs:

   ```sh
   docker compose exec edge-postfix postqueue -p
   ```

   From 0.3.0 on, mail waits 7 days, not 30. **Mail that is older is deleted when its next try
   fails, and a sender at another server is not told.** So if you see mail older than 7 days,
   first remove the reason that stands under it: make room in the full mailbox, or bring the
   store back. Then run `docker compose exec edge-postfix postqueue -f`, wait a minute and look
   again.

   Mail from `MAILER-DAEMON` with the reason `mail to other servers is not available yet` is a
   failure notice that 0.2.0 could not send. You need not do anything: the update deletes it.
8. **Update control alone:** `./nuntius migrate`. This also starts the new control. The rest of the
   server still runs 0.2.0 and takes mail. The command warns that mail waits without a
   filter: the next step ends that. Until step 10 each command also warns about
   `orphan containers (nuntius-valkey-1)`. That is normal: step 10 removes it.
9. **Give the server the role filter and the address of its gate**, here for `mail-one`:

   ```sh
   ./nuntius server roles mail-one --add filter
   ./nuntius server configure mail-one --filter-gate-ipv4 172.29.8.50
   ```

   **Without the second command all mail waits for good.** The address holds for the usual
   `NUNTIUS_SUBNET4`. With another one in `.env`, put that in the place of `172.29`.

   **Allow the network of your office,** here `203.0.113.0/24`. From 0.3.0 on an address is
   [banned](#when-an-address-is-banned) after many wrong logins, and devices with old passwords can get
   the whole office banned for an hour or longer:

   ```sh
   ./nuntius ban allow 203.0.113.0/24
   ```

   Now enter the [trusted senders](#devices-and-services-that-send-as-you) too, if you need any.
10. **Update the rest:** `docker compose up -d --no-build --remove-orphans`. **No `docker compose
    down`:** the networks of 0.2.0 stay as they are. `--remove-orphans` also removes the old container
    `valkey`, which nothing uses any more; its volume `nuntius_valkey-data` stays, and you can delete it
    (`docker volume rm nuntius_valkey-data`). If you have added containers of your own to this Compose
    project, name their file with `-f` too, or they are removed as well.

    From now on mail waits at the other servers, and nobody can send, until the filter is ready.
    That takes some minutes. Nothing is lost; only for mail older than 7 days see step 7. A mail
    that is being delivered in just this moment can arrive twice. Mail that the server had already
    accepted is delivered without the filter.
11. **Wait until this prints two lines**, one with `listener=milter` and one with `listener=filter`.
    One can come some minutes after the other:

    ```sh
    docker compose logs filter-gate edge-gate | grep -E 'listening listener=(milter|filter)'
    ```

    Then send yourself a mail from another provider. If it does not arrive:
    [when mail waits for the filter](#when-mail-waits-for-the-filter).
12. **Try all waiting mail once**, about a minute after `docker compose ps` shows everything as
    healthy, and before you switch on sending for the first domain. A store on another server must
    be healthy too: mail older than 7 days is deleted if this try fails.

    ```sh
    docker compose exec edge-postfix postqueue -f
    docker compose exec edge-postfix postqueue -p          # after a minute: what still waits, and why
    ```
13. [Check both files](#check-the-firewall-file).
14. **Mail to other servers is still off for every domain.** Switch it on only when
    `./nuntius status` shows no mail that has waited for days: [Before you send](#before-you-send).

**Back to 0.2.0:** follow [the steps](agent.md#back-to-020). You can keep the new firewall files.
The edge's lets nothing out there, as the old one.

**From a version before 0.2.0** run `docker compose down --remove-orphans` before step 8. An `up` alone removes
the old network, fails, and leaves mail down; `down` and `up` repair that too.

### Check the firewall file

Now, and after every change of `.env` or of the file, with the containers running. Apply a
change of `.env` first: `docker compose down`, then `docker compose up -d --no-build`.

**1. Is the rest closed?**

```sh
sudo systemctl restart nuntius-edge-firewall
net=$(sed -n 's/^NUNTIUS_SUBNET4=//p' .env)
docker compose exec edge-postfix timeout 3 bash -c "</dev/tcp/${net:-172.29}.3.1/22"; echo "result $?"
sudo nft list table inet nuntius_edge | grep 'jump host'
```

It works only if **both** are true: after 3 seconds the third command prints `result 124`
and no other message, and the last one shows more than 0 packets. Take anything else as
**not protected**, also "Connection refused". Most likely the name of the bridge in the
file is not the one in `.env`.

**2. Do names work?** With the name of any other domain:

```sh
docker compose exec edge-postfix getent ahostsv4 example.org
```

It must print addresses. If it prints nothing, look at these in turn:

- the old file is still loaded, or its addresses are not those of `.env`:
  `sudo nft list chain inet nuntius_edge out` shows what is loaded, and more than 0 packets
  behind `dport 53` if the addresses fit;
- the clock of the server is wrong (`timedatectl`): then no signature of a domain is valid;
- your provider blocks port 53.

**3. Is port 25 open?** Put the name of a mail server of another provider in the place of
`MAILSERVER`, for example the one of an address that you have elsewhere:

```sh
docker compose exec edge-postfix timeout 10 bash -c '</dev/tcp/MAILSERVER/25'; echo "result $?"
```

`result 0` is good. `result 124` after 10 seconds, when the second check was good: your
provider blocks port 25, or the other server does not answer. Try one more server, then ask
your provider.

### Later

This shows how many connections were refused, and who has connections now:

```sh
sudo nft list table inet nuntius_edge
```

- **If an address of yours reaches a number**, for example a larger office, raise it in the
  copy, in the line for IPv4 and in the one for IPv6, and load the file again. The
  comments in the file say how many connections the services take in all.
- **Never use `nft flush ruleset`** while Docker runs, and after you start, restart or reload
  the service `nftables` run `sudo systemctl restart nuntius-edge-firewall docker`: see
  [control's file](tls.md#limit-controls-way-out), which has the same rule. If you have loaded
  them, name `nuntius-egress` and `nuntius-filter-firewall` in that command too.
- **Two installations on one host** need two files. The second one's `.env` has another
  `NUNTIUS_EDGE_BRIDGE`, `NUNTIUS_SUBNET4` and `NUNTIUS_SUBNET6`. Give its copy a file name of its
  own, in it the same values in the `define` lines and another name for the table, everywhere
  `nuntius_edge` stands. Then write a second unit with a name of its own and the new file name in
  `ExecStart` and `ExecReload`, and use these names in the commands on this page. With the same
  table name, loading one file removes the rules of the other. The filter's file needs the same.

What it does not cover:

- **Any public address on the two open ports.** A taken-over Postfix can send mail to
  anybody, and can put data into questions to name servers.
- **Several addresses together.** Four can still fill port 993, fewer while many people are
  connected. Somebody with a large IPv6 network has many /64.
- **Forged addresses.** Somebody who can send packets with the address of one of your
  offices, or of another mail server, can use up its places without any answer: 12
  packets a minute keep it out of port 25, 465 or 587, and 250 out of 993. Open connections go
  on, and mail from another server is late, not lost. If it happens, switch off only the limit:

  ```sh
  sudo sed -i '/jump clients/s/^/#/' /etc/nuntius-edge-firewall.nft
  sudo systemctl restart nuntius-edge-firewall
  ```

  Then one address can take all connections again, but the way out stays closed as before. Do
  not delete the table: that would open everything to the containers. To switch the limit on
  again, run the same with `s/^#//`. Very many forged addresses switch the limit off for new clients.
- A provider's load balancer or proxy that puts its own address in place of the
  client's: then everybody shares the numbers of one address. Raise them, or do not use it.
- Rootless Docker and Docker Desktop: there the bridge is not in the host's network, and
  the file does nothing.

## The firewall file of the filter

For a server with the role filter. From 0.3.0 on two of its containers have a way out:
the resolver `filter-unbound` asks the name servers of other domains, and `filter-freshclam`
fetches the virus signatures. `deploy/filter/egress.nft` limits the first to port 53 and the
second to port 443, both of public addresses. Without the file somebody who takes over one of
them also reaches this host, your local network and the metadata service of a cloud provider.

Install it before the first `docker compose up` with 0.3.0:

1. Copy it, and compare the `define` lines with your `.env`:

   ```sh
   sudo install -m 0644 deploy/filter/egress.nft /etc/nuntius-filter-firewall.nft
   grep '^define' /etc/nuntius-filter-firewall.nft
   grep -E '^NUNTIUS_(FILTER_BRIDGE|SUBNET4|SUBNET6)=' .env
   ```

   If you have changed one of the three in `.env`, change it in the copy too. With another name
   of the bridge the file does **nothing**; with other addresses the filter cannot look up
   names. An `.env` from 0.2.0 has no `NUNTIUS_FILTER_BRIDGE`; then the name is
   `nuntius-filter`, as in the file. Your own public networks go into `blocked4` and `blocked6`,
   as with the edge's file.
2. Make its unit from the edge's:

   ```sh
   sed "s/nuntius-edge-firewall/nuntius-filter-firewall/; s/edge role/filter role/" \
     /etc/systemd/system/nuntius-edge-firewall.service |
     sudo tee /etc/systemd/system/nuntius-filter-firewall.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now nuntius-filter-firewall.service
   systemctl status nuntius-filter-firewall.service
   ```

   On a server without the role edge write that file by hand, with the text from
   [Install the firewall file](#install-the-firewall-file) and `nuntius-filter-firewall.nft` in
   `ExecStart` and `ExecReload`. The status must say "active".
3. When the containers run, check it. As with the edge's file, the third command must print
   `result 124` after 3 seconds, and the last one more than 0 packets:

   ```sh
   sudo systemctl restart nuntius-filter-firewall
   net=$(sed -n 's/^NUNTIUS_SUBNET4=//p' .env)
   docker compose exec filter-unbound timeout 3 bash -c "</dev/tcp/${net:-172.29}.10.1/22"; echo "result $?"
   sudo nft list table inet nuntius_filter | grep 'jump host'
   ```

## The first domain and mailbox

On the server with control, when `./nuntius server list` shows the store as `active`:

```sh
./nuntius group add example
./nuntius domain add example.org --group example
./nuntius mailbox add anna@example.org --quota 5GiB
./nuntius alias add info@example.org --target anna@example.org
./nuntius alias add postmaster@example.org --target anna@example.org
```

- **A group** holds the domains that belong together, for example those of one company. A domain
  stays in its group for good, and an alias leads only to mailboxes of its own group.
- `mailbox add` asks for the password twice, at least 12 characters.
- **An MX record** in the DNS of your domain must name your mail server, for example
  `example.org. IN MX 10 mail.example.org.` Until then no mail from outside arrives.

Then [get the certificate](tls.md), [allow the network of your office](#when-an-address-is-banned),
and do the steps in [Before you send](#before-you-send).

## Mail programs

### Settings

| | Server | Port | Encryption |
|---|---|---:|---|
| IMAP | your mail name, such as `mail.example.org` | 993 | SSL/TLS |
| POP3 | the same | 995 | SSL/TLS |
| Outgoing (SMTP) | the same | 465 | SSL/TLS |
| Outgoing, if a program cannot do 465 | the same | 587 | STARTTLS |

- **The user name is the whole address** of the mailbox, `name@example.org`. An alias
  cannot log in.
- There is no login without encryption (TLS 1.2 or later).
- A user can send from the own address, from the same name in an alias domain, and from
  addresses that you allow with send-as. Anything else gets `553`.

### Before you open the ports

1. **Free the ports.** 465, 587, 993 and 995 must be free on `EDGE_IPV4` and
   `EDGE_IPV6`, or `edge-postfix` and `edge-dovecot` do not start.
   For `edge-postfix` that also means no incoming mail. Look with
   `ss -ltnp | grep -E ':(465|587|993|995) '`.
2. **Get the certificate** ([certificate](tls.md)). Until the server has one, nobody can
   log in: 465, 993 and 995 close the connection, and 587 refuses STARTTLS.
3. **[Load the firewall file](#load-the-firewall-file)** on the server, and with the role filter
   also [the filter's](#the-firewall-file-of-the-filter). Without the first one address can
   take all connections on 993 and 995; without either, a taken-over container reaches your
   local network.
4. **Open the ports in the firewall** of your provider: 25, 465, 587, 993, 995, and
   443 if Nuntius gets the certificate from Let's Encrypt.

### Without IPv6

Does this server have no IPv6 address, or can you not set the reverse name for it? Then
`.env` must have `EDGE_IPV6=2001:db8::10`, as in `.env.example`, and your mail name no AAAA record. Mail
goes out over IPv4 only. The server does not have this address, and without these two commands the
edge does not start:

```sh
echo 'net.ipv6.ip_nonlocal_bind=1' | sudo tee /etc/sysctl.d/91-nuntius.conf
sudo sysctl -p /etc/sysctl.d/91-nuntius.conf
```

This setting lets programs listen on an IPv6 address that the server does not have. It stays after a
restart of the server. Does Nuntius run already? Then run `docker compose down` and
`docker compose up -d --no-build`.

Does the server get an IPv6 address later? Then delete the file and run
`sudo sysctl -w net.ipv6.ip_nonlocal_bind=0` before you change `EDGE_IPV6`. Otherwise nothing stops a
wrong address.

After every change of `EDGE_IPV4` or `EDGE_IPV6` run `docker compose down` and then
`docker compose up -d --no-build`. With `up` alone the edge can lose its DNS: everything looks healthy,
but mail to other servers waits.

### Before you send

Mail to mailboxes on this installation always arrives. **Mail to other servers is off at first,
for each domain.** Until you switch it on, the server answers `450 4.7.1 sending to other
servers is off for this domain`. The mail program shows the error and keeps the mail.

Do these steps in this order. Without the first four, other servers refuse your mail or put it
into the folder for spam.

1. **Port 25 for outgoing mail** must be open at your provider, and the
   [firewall file](#load-the-firewall-file) of this version must be loaded.
   [This check](#check-the-firewall-file) shows both.
2. **Reverse DNS:** ask your provider to set the name for `EDGE_IPV4`, and for `EDGE_IPV6` if you
   use it, to your mail name, such as `mail.example.org`. The mail name must lead to the same
   addresses. If you cannot set it for IPv6, [do without IPv6](#without-ipv6).
3. **SPF:** `./nuntius domain dns example.org` prints all DNS records for this domain. Two of
   them are for SPF. Set both:

   ```text
   example.org.       IN TXT  "v=spf1 mx ~all"
   mail.example.org.  IN TXT  "v=spf1 a -all"
   ```

   - The first is for the mail of your users. It allows the server that your MX record names. If
     that is another server, add `ip4:<EDGE_IPV4>`, and `ip6:<EDGE_IPV6>` only if you use IPv6. If
     other servers also send mail for this domain, for example those of a newsletter service, they
     must be in the record too.
   - The second is for mail that comes from your mail name: [failure notices](#failure-notices),
     and [mail that is forwarded](#mail-that-is-forwarded-to-other-servers). Without it other servers
     can refuse the notices, and they refuse most of the forwarded mail. You need it once for all
     domains. If your mail name is itself one of your domains, it has the first record already, and
     that is enough: a name can have only one.
4. **DKIM:** `./nuntius dkim add example.org --selector <name>` prints a DNS record. Put it into
   your DNS, wait until everybody can see it, and run
   `./nuntius dkim activate example.org --selector <name>`. An alias domain needs its own key.
5. **DMARC:** a TXT record at `_dmarc.example.org`. `"v=DMARC1; p=none"` is a good start: it asks
   the others to change nothing.
6. **Look at `./nuntius status`:** no mail there has waited for days. Repair or delete it first.
7. **Switch it on:** `./nuntius domain sending on example.org`. Send a mail to an address
   that you have at another provider and see whether it arrives and whether SPF and DKIM are good
   there; many mail programs show it under "show original" or "source".

`./nuntius domain sending off example.org` ends it within a minute. Mail that already waits
then stays on the server until you switch sending on again, or until its 7 days are over. Only a
waiting mail without a sender, such as a read receipt, still goes out while another domain is on.

**What to know about mail to other servers:**

- **At most 10 mails go out at the same time, and 5 to one domain.** The rest waits for some
  seconds. Two servers that answer very slowly can hold all 10.
- **TLS is used if the other server offers it.** If it does not, the mail goes there in plain text.
- **Nuntius asks the DNS for the domain of each recipient.** The name servers of that domain can
  see it. The other server gets the mail with its whole text, but not the IP address of
  the person who sent it.
- **An address with a number instead of a domain**, such as `name@[192.0.2.1]`, is refused.
- **An alias that leads to other servers** works for mail of your users and for mail from outside.
  For your users' mail, sending must be on for the domain of the user; for mail from outside, for
  the domain of the alias ([below](#mail-that-is-forwarded-to-other-servers)).
- **Some mails arrive with a broken signature:** those with a line of more than 998 characters,
  and those with letters such as `ä` in plain 8-bit form, if a server on the way cannot take
  them so. They are changed on the way. Usual mail programs avoid both; a script or a device
  may not. SPF still confirms such a mail.
- If an answer of the other server gets lost at the very end, it can get a mail twice. That is so
  with every mail server.

### Mail that is forwarded to other servers

If an alias has a target at another server, mail from outside to this alias goes on to that
server. Targets here get the mail as always. First [switch on sending](#before-you-send) for the
domain of the alias, or the first command is refused. To make such an alias, and to change it later:

```sh
./nuntius alias add sales@example.org --target anna@example.org --add-external anna@example.net
./nuntius alias set sales@example.org --remove-external anna@example.net
```

**The other server sees another sender.** The sender address on the envelope becomes a return
address of your server, such as `SRS0=…@mail.example.org`. Without this the other server would
refuse most mail, because your server may not send for the domain of the first sender. The `From`
line and the text do not change.

**Your mail name needs two things in the DNS:** its own SPF record
([step 3](#before-you-send)), or other servers refuse most of this mail; and an address that
leads to a server with the role edge, because the notices come back to it.

**If the other server refuses the mail,** its first sender gets a notice. The notice names the
alias, not the target. But it repeats the answer of the other server, without mail addresses, and
that text can name the server or its domain. A return address works for 21 days and takes only such notices.

**Some mail is not forwarded.** The sender gets `554 5.7.1 not forwarded to another server:` and one
of these reasons:

| The reason | What to do |
|---|---|
| `neither SPF nor DKIM confirms the sender` | The owner of the sender's domain must set up SPF or DKIM. Until then the mail can only go to a mailbox here |
| `own address not confirmed` | See [Devices and services that send as you](#devices-and-services-that-send-as-you) |
| `looks like spam`, `program file attached`, `possible virus` | To a mailbox here such mail goes into Junk. It never leaves your server |
| `it was already forwarded once` | The other server sends the mail back to you. Take the target out of the alias, or end the forward there |

**If the other server sends the mail on to a mailbox here, it can land in Junk** with the reason
`own address not confirmed`, because it comes back with a return address of your server as its
sender. Let the alias lead to that mailbox directly.

The answer is for the whole mail: if it also had recipients here, they do not get it either. A copy
is usually [in the quarantine](#refused-mail). `quarantine release` delivers it only to mailboxes
here, never to the target outside.

**Some mail is refused by the other server** although all is well here: mail of domains that ask
for refusal (DMARC `reject`) and that have no DKIM signature. The first sender gets a notice. Only a
mailbox here helps.

**One mail can name an alias twice**, for example with two different `+word`. If it does so more
often, the other server gets `450` for the rest and sends them again later.

**At most 200 mails an hour and 1,000 a day are forwarded for one alias, and 2,000 an hour for all
aliases of a server.** Each target outside counts. While an alias is at its limit, new mail to it waits at
its sender (`450`), also for targets here. Mail that your server has already taken waits here and
goes out later. The log of `nuntius-edge` then says
`limit for forwarded mail reached`, at most once an hour for each alias. Your users' own limits do
not change.

**At most 20 failure notices an hour come back to one first sender, and 200 to all.** More wait at
the server that sends them (`450`).

**Sending must be on for the domain of the alias.** If it is off, mail from outside to this alias
waits at its sender (`450`), also for targets here. After some days the sender gives up. Mail that
already waits for the other server can still go out while sending is on for another domain.

### Failure notices

If a mail cannot be delivered, the sender gets a mail from `MAILER-DAEMON`. It has the
address that the sender wrote to, the reason, and the header lines of the mail, not its text.
If the address was an alias, Nuntius does not say where it leads. But the notice repeats the other
server's own answer, and that can name its machine or its domain.

| The notice says | It means |
|---|---|
| `the other server said: …` | The answer of the other server. An address in it is shown as `(address)` |
| `no connection to the other server: …` | It could not be reached for 7 days |
| `the connection to the other server broke off` | The same, in the middle of the mail |
| `no mail server was found for the domain of this address` | The domain does not exist, often a typing error, or its DNS does not work |
| `the domain of this address takes no mail` | Its owner says so in the DNS |
| `this mail is too large for the other server` | Send a link, or smaller parts |
| `the other server did not take this mail` | It gave no reason that can be shown |
| `the mailbox could not take this mail`, some with the answer of the store | A mailbox here, for example a full one |
| `the server of the mailbox was not reached` | A store here was away for 7 days |
| `this mail waits to be forwarded` | It could not be forwarded for 7 days. Either sending is off for the domain of the alias: switch it [on](#before-you-send). Or the alias is always at [its limit](#mail-that-is-forwarded-to-other-servers): the log of `nuntius-edge` says `limit for forwarded mail reached`. Then use fewer targets, or a mailbox here |
| `this mail could not be forwarded` | The alias does not lead to this address any more |
| `not forwarded: the filter has a doubt` | The filter did not know yet that the alias leads outside. If the alias is new, send the mail again. If it happens again, the filter's server perhaps does not reach control: `./nuntius server list` shows it |

**Nobody gets a notice** in these cases:

- The mail had no sender, such as a read receipt or another notice.
- The mail came from outside and [nothing confirms its sender](#mail-from-outside-whose-sender-is-not-confirmed).
- The sender is at another server, and sending is off for all your domains.
- The notice itself cannot be delivered.
- The mail was forwarded, and no return address can be made for its first sender: the address is
  very long, or has a letter outside `a` to `z`, such as `ü`. The other server then gets the mail
  without a sender address.
- The mail had no sender, and the filter had a doubt after the server had taken it. The log of
  `edge-postfix` shows it with `X-Nuntius-Stay` and the reason.

### A password was stolen

Somebody else sends mail with the password of one of your users. Do these steps in this order.
The address is the one that the person logs in with.

1. **On control, set a new password:**

   ```sh
   ./nuntius mailbox set <address> --password-stdin
   ```

   It asks for the new password twice and does not show what you type; use at least 12 characters.
   Within seconds the old password no longer works, and
   [open connections end](#when-you-disable-a-mailbox-or-change-a-password). Mail to this person
   still arrives.
2. **On every server with the role edge, look at what still waits:**

   ```sh
   docker compose exec edge-postfix nuntius-queue <address>
   ```

   It shows every waiting mail that was sent with this login, also with another sender or with
   none, and how long it waits and to whom it goes. A mail without a login is shown too if it
   has this sender; it says `(no login)`.
3. **Delete it:** the same command with `--delete` at the end. This cannot be undone, and it also
   deletes what the user wrote and what still waits. The command says how many mails are gone.
   To delete only some of them, use `docker compose exec edge-postfix postsuper -d <ID>`.
4. **Tell the person the new password** in a safe way, for example by phone, not by mail.

To lock the mailbox at once instead, run `./nuntius mailbox set <address> --state disabled`: nobody
can log in, but mail to this mailbox is refused until you run the same with `--state active`.

Mail that has left the queue cannot be called back.

### After the theft of a key

A server with the role filter has the private DKIM keys. If somebody could read them
there, or on control, that person can sign mail as your domain. Do this for each domain
and each alias domain:

1. **Make a new key:** `./nuntius dkim add <domain>`. Publish the record that it prints
   and wait until it is visible.
2. **Use it:** `./nuntius dkim activate <domain> --selector <new>`.
3. **Delete the old one at once:** `./nuntius dkim retire <domain> --selector <old> --now`.
4. **Remove the old DNS record.** Only this makes the stolen key worthless. Mail that is
   still on its way with the old signature can then be refused or land in spam.

Every edge has the SRS key, which protects the return addresses of forwarded mail. If that was stolen:
`./nuntius srs rotate --now`. Notices for mail that was forwarded in the last 21 days then do not come
back to their senders.

If control's log says `a DKIM key does not open and is not published`, the stored key is
damaged. Do steps 1 to 3; mail from this domain to the internet waits until then.

**An older secrets export also opens keys that you made after it,** as long as you have the
database: the keys are stored there, sealed. The export has the key that opens them.

### When a login fails

| The mail program says | Meaning |
|---|---|
| Wrong password (`535`, `AUTHENTICATIONFAILED`) | The password, the address or the protocol is really not allowed. The answer comes after 2 seconds, and after several wrong passwords from one address after up to 17 |
| Temporary error (`454`, `450`, `421`, `UNAVAILABLE`, `SYS/TEMP`), or the connection closes | A part of the server is away (only for sending: also [the filter](#when-mail-waits-for-the-filter)), a limit is reached, or the address is banned for 1 to 24 hours ([below](#when-an-address-is-banned)). The password is not the reason; the program tries again |

The log of `edge-postfix` (`authentication failed`) and of `edge-dovecot` names the address
and the account of a failed login. `not-an-address` means that the user name was no plain
mail address.

In the log of `edge-postfix` the account of a login that worked has eight characters in
front: `sasl_username=1a2b3c4d/name@example.org`. So search for `/name@example.org` to
find these, and for `sasl_username=name@example.org` to find refused logins. The
characters change with the password and when `nuntius-edge` starts again. They say
nothing about the password.

One address may try 30 SMTP logins and open 60 connections a minute on each of the ports 465 and 587. One address (for IPv6 one /64) also gets at most 6 of the 10 places for password checks, so when all mail programs of an office behind one address connect at once, for example after an outage, they may need several tries, which takes up to a few minutes. The programs get a temporary error meanwhile, not "wrong password". The number of connections from one address is limited only if you [load the firewall file](#load-the-firewall-file): without it, somebody who opens very many to 993 or 995 can keep all others from logging in while it lasts.

### When an address is banned

An address that tries 10 different wrong logins in 10 minutes gets a temporary error for one
hour, on IMAP, POP3 and SMTP, also with the right password. The log of `nuntius-edge` says
`address banned` with the address. For IPv6 the whole /64 is banned.

- **The ban counts on every edge**, after about 15 seconds. If the servers could not reach
  control for a time, it takes a little more than two minutes after the outage.
- **It ends by itself after an hour.** If the same address is banned again within a day after
  that, the ban lasts 4 hours, and the next one 24 hours. It never gets longer than that.
  After a quiet day it is one hour again.
- **The same wrong password again counts once.** One phone with an old password does not
  ban its office, however often it tries. The server remembers up to 32 such old logins for
  each address. If more devices than that have an old password, for example after you changed
  very many, set the new one on the devices first, or switch them off: otherwise they can get
  their office banned again and again.
- **30 instead of 10** are allowed if somebody at that address logged in within the last 24
  hours. After a weekend, or with a new address from the provider, an office starts with 10
  until the first good login. Programs that have the right password saved usually log in first.
- Open connections go on, and mail from other servers still arrives.
- **Private networks are never banned.** If the log says `many wrong logins from an address
  that is never banned` and names the gateway of a Docker network, Docker hides the
  addresses of your users, and nobody can be banned.

**Who is banned, and how to end a ban.** On the server with the role control:

```sh
./nuntius ban list
./nuntius ban remove 198.51.100.7
```

The list has the start, the end and the edge that made the ban. With `--all` it also has the
bans of the last 30 days that are over. `ban remove` ends the ban on every edge, usually
within 15 seconds, and the next ban of this address lasts one hour again. For an IPv6 address
it means the whole /64. `ban remove` of a larger network, such as 198.51.100.0/24, does not end
the bans of single addresses inside it and says `no active ban`: name each address, or use
`ban allow`, which ends them all.

**Never ban an office.** Give its network, or its one address:

```sh
./nuntius ban allow 203.0.113.0/24
./nuntius ban allow --remove 203.0.113.0/24
```

The first command also ends the bans inside the network. The second one takes it off the list
again. Up to 1,000 networks are possible, IPv4 from /16 and IPv6 from /32. **Do this before you
change many passwords at once**, or all programs with the old passwords get their office
banned. From an allowed network somebody can guess passwords without end, so allow only
networks that you trust.

**When control does not run,** each edge goes on alone: it keeps the bans that it knows until
they end, and bans new addresses for an hour. The commands do not work then. To lift the bans
of one edge, restart `nuntius-edge` there:

```sh
docker compose restart nuntius-edge
```

Mail programs that are sending just then have to connect again. While control runs, a restart
does not help: the edge gets the list back within seconds.

If very many addresses are banned at the same time (2,000 on all edges together, or 1,000
from one edge), control takes no more and says so in its log. A further ban then counts only on
the edge that made it, for an hour, and `ban list` does not show it.

**Tell your users: do not change the password.** Thunderbird shows for sending (`454`) the same
window as for a wrong password. Choose "try again" later there, or cancel; the saved
password stays. For reading mail it only shows the server's reason.

Slow guessing, and guessing from very many addresses, does not lead to a ban. Long passwords
help against both.

### How much one mailbox can send

| | Recipients |
|---|---:|
| One mailbox in an hour | 200 |
| One mailbox in a day | 1,000 |
| All mailboxes of one edge in an hour | 2,000 |

- **Recipients count, not mails:** a mail to 20 people counts as 20, those on this server
  included. An alias counts as one for its mailboxes here, and each address outside that it
  leads to counts as one more. If it leads only to addresses outside, only these count.
- Above a limit the mail gets `450 Too many recipients in the last hour (200)`. The mail
  program shows the error and keeps the mail; later it can be sent. A refused mail counts
  nothing.
- **A mail to more people than the limit allows** gets `550` and never goes out in one
  piece. Send a newsletter in parts of at most 200, one an hour.
- When `nuntius-edge` starts again, the numbers start from zero.

Change the limits with `./nuntius sending-limit set`, and those of one mailbox with
`./nuntius mailbox set <address> --limit-hour <number> --limit-day <number>`;
`./nuntius sending-limit show` shows them. **One mailbox gets at most half of the edge's hour**,
so for more than 1,000 in an hour raise that too:
`./nuntius sending-limit set --edge-hour <number>`.

**When a limit is reached, the log of `nuntius-edge` says `sending limit reached`** with the
mailbox, at most once an hour for each. Ask the user. If it was not the user, somebody else
has the password: [set a new password and delete what waits](#a-password-was-stolen). That also
ends the open connections. `limit=edge` means that all mailboxes together reached the limit.

### When you disable a mailbox or change a password

Connections for sending that are already open end too, as soon as the change has reached the
edge, usually within seconds:

- The next recipient, the next mail and also a mail whose text is still being sent get
  `421 … Please log in again`, and the connection closes. An idle connection can stay open
  for some minutes, but nobody can send with it.
- Mail that the server had already accepted is still delivered. To stop it too:
  [A password was stolen](#a-password-was-stolen).
- After a new password the mail program connects again and asks for it.
- **When `nuntius-edge` starts again**, for example with an update, all open connections for
  sending get the same `421` once. The passwords stay valid: the mail program connects
  again, or shows an error, and then sending again works.

### Known limits

- One user of the installation can write the name of another person of the same domain into the
  `From` line. Only the domain is checked. The lines `Sender` and `Resent-From` are not checked.
- **Mail from outside to a mailbox here that uses one of your own addresses without a proof is not
  refused.** It arrives [in the folder Junk](#devices-and-services-that-send-as-you). The name of a colleague
  beside a foreign address is no reason for that. Tell your users not to trust the name alone.
- A broken program that sends its login without waiting for the answer to `EHLO` is
  refused with `554`, and the log of `edge-postfix` then holds the start of what it sent,
  the password included. Usual mail programs wait. Look for
  `improper command pipelining` before you pass that log on, and change the password.
- **One connection has a highest speed**, which goes down with the distance: at 50 ms
  about 9 MB/s for reading mail and 3.5 MB/s for storing or sending it, at 100 ms half of that.
  At 50 ms a mail of 25 MB takes about 3 and 7 seconds. This keeps slow connections of one
  user from filling the memory of `edge-dovecot`, which would end everybody's connections.
- **The host must allow these buffers.** `docker-compose.yml` sets `net.ipv4.tcp_rmem` and
  `net.ipv4.tcp_wmem` for `edge-dovecot` and `edge-postfix`, only inside their containers.
  If Docker cannot set them, the two containers do not start, and the error of
  `docker compose up` names the setting. That happens with `network_mode: host`. Rootless
  Docker is not supported for `edge-dovecot` anyway.

## Stored mail

### What is encrypted, and what is not

- **The mails themselves are encrypted** on the volume `store-mail`, with one mail key
  for the whole installation. Without that key nobody can read them, you neither: run
  `./nuntius secrets export` once ([the commands](#update-from-020), step 3), and keep the
  export and its passphrase apart from the server.
- **The index is not encrypted**, so that mail programs show folders fast. The volume
  `store-index` holds of every mail, in plain text:
  - the header fields `Date`, `Subject`, `From`, `Sender`, `Reply-To`, `To`, `Cc`, `Bcc`,
    `Message-ID`, `In-Reply-To` and `References`, and any other header field that a mail
    program asks for;
  - its structure: the types and sizes of its parts, with the names and descriptions of
    attachments, and for a mail that is attached to it also sender, recipients and
    subject;
  - its size, the time it arrived, and its flags, such as "read".
- **The text of a mail and the content of attachments are never in the index**, not even
  the preview that some mail programs show in their lists.
- Addresses of mailboxes, names of folders and names of labels are in plain text on both
  volumes.
- **Mail that waits is not encrypted.** Every mail goes through the volume `postfix-spool`
  of the edge with its whole text and all attachments. Usually that takes a moment, but
  while a mailbox is full or its store is away it can be up to 7 days
  ([Mail that waits](#mail-that-waits)).
- For a moment, while it is delivered, every mail is also in plain text in the volume
  `edge-lmtp-temp`, and a large one on the disk of the store, there probably also while a
  mail program reads it.
- **The logs** name senders, recipients, users and the IP addresses of mail programs, and in
  a rare case a password ([Known limits](#known-limits)). By default they are in the host's
  journal, which decides how long they stay.
- The database (volume `postgres-data`) and its copy on each edge (`edge-replica`) hold all
  addresses and aliases in plain text. Passwords of mailboxes are there only as hashes.
- **Refused mail.** Nuntius keeps a copy of mail that the filter refused, for 30 days. You
  can change this to between 1 and 90 days. The copy, the addresses and the subject are
  encrypted; the time, the size and the kind of reason are not. Whoever runs this server can
  read these copies. Each look with the `quarantine` commands is written to the audit log and
  stays there for 30 days. When you release a mail, the database also has, not encrypted, which
  mailbox it went to and when. That goes with the mail; the audit log keeps the mailbox
  addresses for 30 days, also after you deleted the mail. Tell your users that refused mail is kept.
  More: [Refused mail](#refused-mail).
- **On the server with the role filter** are the private DKIM keys (volume `filter-data`,
  [if one is stolen](#after-the-theft-of-a-key)) and [what the filter has learned](#what-the-filter-learns-from-your-users)
  (`filter-valkey-data`). During a check ClamAV has the whole mail [in temporary files](#the-filter).
- The mail key is on the same disk too: in the volume with the keys, and as a copy inside
  the container `store-dovecot`, until the container is made again. So are the private key
  of the public certificate, on each edge, and the keys and the password that the servers
  use among themselves.

**So encrypt the disk of every server**, swap included (for example with LUKS). This also
protects the keys. Treat a backup of any of these volumes as confidential. Leave
`store-index` out if you like: Dovecot builds the index again from the mails.

#### An index from elsewhere

An index that Dovecot wrote with other settings, for example one that you bring from
mailcow, can hold the first words of mails. They stay until you delete the cache files once:

```sh
docker compose exec store-dovecot find /var/lib/dovecot -name dovecot.index.cache -delete
```

This touches no mail, no flags and no numbering; Dovecot fills the cache again while mail
programs use it. Nuntius 0.1.x stored no mail, so its index needs nothing.

### Quota

A mailbox with quota 0 has no limit. For the others:

- **A full mailbox loses no mail at once.** The delivery is put off with
  `452 4.2.2` and tried again until the lifetime of the mail queue ends. Free some
  space or raise the quota before that.
- **To free space, delete mails and then empty the trash.** Most mail programs delete by
  moving a mail to the trash, so the trash has 100 MB of extra room above the quota. This
  goes by the name of the folder: `Trash`, `Deleted Items`, `Deleted Messages`,
  `Papierkorb`, `Gelöschte Elemente` and `Gelöschte Objekte`. They share the 100 MB.
  In a full mailbox, move less than 100 MB at a time. If your mail program calls its
  trash otherwise, or if the 100 MB are used, empty the trash or delete without it.
  The mails in the trash count, so new mail arrives only after it is emptied.
- The mail that crosses the limit still arrives if the mailbox then is at most 10 MB
  above its quota.
- **A mail larger than the quota plus 10 MB can never arrive**, not even in an empty
  mailbox. Set quotas well above 100 MB.
- A user can keep up to 100 MB above the quota in the trash for good. Count 100 MB more
  per mailbox when you plan the disk.

### The folder Junk

Every mailbox has the folder `Junk`. Doubtful mail arrives there instead of in the inbox.
The line `X-Nuntius-Reason` in the header of the mail says why, with the points that the mail got:

| Text | Why |
|---|---|
| `looks like spam` | Several signs together gave 6 points or more |
| `own address not confirmed` | It uses one of your addresses [without a proof](#devices-and-services-that-send-as-you), or its `From` line cannot be read clearly |
| `program file attached` | A file that starts a program, also in an archive |
| `possible virus` | ClamAV has a suspicion, but knows no virus of that kind |

- Look into it now and then: a normal mail can be there by mistake. Move it to the inbox, and
  [teach the filter](#teach-the-filter).
- Nuntius deletes nothing from it, and it counts for the quota.
- If a mail program shows two such folders, for example "Spam" and "Junk", doubtful mail
  is in `Junk`.
- **POP3 programs do not show this folder.** Use IMAP.

### Refused mail

When the filter refuses a mail from outside, for example because of a virus, the sender gets
`554` and nobody receives the mail. The server with the role control keeps a copy, so that you
can look into it when somebody misses a mail. Mail that your own users send is refused without a
copy: they see the error at once.

**If control cannot be reached**, the mail is refused all the same. The filter tries for a few
minutes to hand over the copy. After that there is none, and the log of `filter-rspamd` says
`no copy of the refused mail`. The same happens when many mails are refused at the same moment:
at most ten copies, or 50 MiB, can wait.

```sh
./nuntius quarantine list
./nuntius quarantine show 5
./nuntius quarantine export 5 > refused.eml
./nuntius quarantine release 5
./nuntius quarantine delete 5
```

- **`list`** shows the newest 50 and how much is used. `--limit`, `--reason virus|spam|rule`,
  `--from` and `--to` choose others. `--to` knows at most the first 20 recipients of a mail.
  The reason `rule` means: the mail was for an alias with a target outside and was not allowed to
  leave. `show` says why.
- **`show`** shows sender, recipients, subject, the address that sent the mail, what was found
  and the header lines, and who got the mail after a release. It never shows the text.
- **`export`** writes the mail to a file, as it came. A mail with a virus also needs
  `--with-virus`. **The file can be dangerous:** keep the ending `.eml`, and do not open it on
  the server or in a mail program with real accounts.
- **`release`** delivers the mail after all: [below](#release-a-mail).
- **`delete`** also takes many at once: `--reason spam`, `--before 2027-01-31` or both. It only
  counts them until you add `--yes`.

**How long.** A refused mail is deleted after 30 days, within an hour after that.
`./nuntius quarantine retention 14` changes the days, for the mails that are there as well. If some
of them have to go then, it says how many and needs `--yes`. Set the clock of the server
right: if it is far ahead, all copies are deleted within an hour. A mail that arrives
while it is ahead is kept longer, by as much as the clock was ahead.

**How much.** A copy can have 25 MiB and all together 2 GiB. The data about a mail are kept for up
to 50,000 mails. Above that:

| `COPY` in the list | Meaning |
|---|---|
| `none: too large` | The mail has more than 25 MiB |
| `none: store full` | There was no room, or the mail has a virus and its copy was deleted early: when other refused mail needs the room, the oldest copies with a virus go first, never one of a mail that you released. The data about the mail stay. If only other copies are left, make room with `delete`. After you deleted much, the room can take some minutes to be free |
| `none: failed` | The connection broke, or Nuntius stopped, while the copy was being stored |
| `missing` | The copy is not in the database, for example after a restore from a backup without the copies |

The mail is refused in all these cases, and the sender learns it.

If the list ends with `No copies come from the filter of …`, that server has no certificate to hand
over copies. Mail is refused as before; `docker compose logs agent` there says why.

#### Release a mail

**Before you release:** a mail that urges you to do so is not a reason. Look at the sender and the
finding with `show`.

```sh
./nuntius quarantine release 5
```

- **Who gets it:** the mailboxes here that its recipients lead to **today**, also through an alias.
  An address outside this installation gets nothing, and the command names it. If the mail had
  more than 20 recipients, at most the first 20 are known.
- **It passes no filter again** and lies in the inbox like any other mail, without a warning. With the
  reason `rule` this means: nothing shows that the sender address, one of yours, is real.
- **A mail with a virus** also needs `--with-virus`. **It can harm the computer of whoever opens
  it.** Ask the sender for a clean file instead.
- **Usually it is there within seconds.** If a mailbox is full or its store is away, Nuntius tries again
  after 1, 5, 15 and 60 minutes. If a server stops at the wrong moment, it can take more than ten
  minutes. `./nuntius quarantine show 5` says who has the mail and why somebody has not.
- **`did not reach` or `did not arrive`, without `yet`:** all tries are over. Put the cause right and repeat the
  command. It delivers only to those who do not have the mail.
- **`may have arrived`:** the mail went out, but no answer came. Look into the mailbox. In
  such a case it can also be there twice.
- **Once more:** `--again` also delivers to those who have it already.
- **The copy stays** in the quarantine until its time is over. After that, or after `delete`, whoever does
  not have the mail does not get it.
- Released mail has the line `X-Nuntius-Released` with the time, and `X-Nuntius-Sender` with the
  sender that it came from.

**In the database** all this is encrypted, except the time, the size, the kind of reason, the
name of the filter's server, the state of the copy, and, after a release, the mailboxes and what
became of it. The key comes from the key-encryption
key: without it nobody can read the copies, you neither.

**Backups** of the database contain the copies. That is up to 2 GiB more, and in plain
`pg_dump` twice as much. To leave them out:

```sh
docker compose exec -T postgres pg_dump -U nuntius -Fc --exclude-table-data=refused_mail_pieces nuntius > nuntius.dump
```

After a restore, mail that you had deleted by hand is there again: delete it once more. What is
due goes by itself. A release that was not finished at the time of the backup goes on, so a mail can
arrive once more.

### Number of connections

The limits are made for about 50 active mailboxes on one store:

| | At the same time |
|---|---:|
| IMAP connections | 200 |
| POP3 connections | 20 |
| IMAP connections of one user, one after another | 20 |
| POP3 connections of one user, one after another | 3 |
| Logins of one user within 30 seconds | 20 IMAP, 5 POP3 |
| SMTP connections of all mail programs | 15 on each of 465 and 587, 10 from one address |
| New SMTP connections from one address in a minute | 60 on each of 25, 465 and 587 |
| Connections from one address, with the [firewall file](#load-the-firewall-file) | 250 on 993, 60 on 995 |

The limits of one user count over all devices and addresses. Somebody who
opens many connections at the same moment on purpose can get up to 39 for IMAP and 7 for
POP3, but no more. All others of this user then get a temporary error.

A mail program opens several IMAP connections, often one per folder. Ten users with 20
connections each use all 200. Then a further login fails after some seconds, at times
after half a minute, with a temporary error, not with "wrong password", and works again
when others disconnect. Mail still arrives meanwhile.

When all IMAP connections are in use, the log of `store-dovecot` says
`service(imap): process_limit (200) reached`.

For more than about 50 active mailboxes see [Larger server](larger-server.md).

### When something is missing

| What happened | What Nuntius does |
|---|---|
| The disk is full | New mail is put off (`451`), stored mail stays readable. Free space; nothing else is needed |
| The mail key is missing | New mail is put off, and nothing is stored unencrypted. `store-dovecot` may not start |
| Another mail key is in place | Old mail cannot be read, but no file is changed. With the old key it is readable again. Mail that arrived meanwhile needs the other key: **keep both** |
| `store-index` is lost | Dovecot builds the index again. Mail programs may load their folders again |
