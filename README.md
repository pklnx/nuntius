# Nuntius

Nuntius is a mail server for several servers working together. It builds
on Postfix, Dovecot, rspamd, ClamAV, olefy, Unbound and SOGo, and runs as
Docker Compose projects, one per server. Each server takes one or more roles:
control, edge, store, filter and groupware. Nuntius places mailboxes on mail
stores and routes all traffic to them, so servers can be added without
changing how mail reaches a mailbox.

**Status: In development, for trying out.** Nuntius can do the daily mail of a small
company. What a server that you depend on also needs is still missing: a complete way to
restore a backup, webmail, and a web page for administration.

Nuntius receives mail, checks it for viruses and spam, stores it encrypted and serves it
over IMAP and POP3, and sends mail to other servers. The spam filter has to learn first, and
it asks block lists only if you switch them on. SOGo cannot be used yet (0.5.0). The Compose
template sets up one server with all roles.

Nuntius is developed with AI assistance; every change goes through
independent reviews and automated checks.

## Development

How work is planned, reviewed and merged is described in
[docs/development/process.md](docs/development/process.md). The checks that
run on every pull request are in
[docs/development/index.md](docs/development/index.md).

## Operations

Moving the reference installation from mailcow to Nuntius:
[docs/operations/mailcow-migration.md](docs/operations/mailcow-migration.md)
(a skeleton that grows with the milestones).

Joining a server to control, and updating several servers:
[docs/operations/agent.md](docs/operations/agent.md).

The certificate for mail programs:
[docs/operations/tls.md](docs/operations/tls.md).

The first mailbox, receiving and sending mail, the filter, bans, the update from
0.2.0, what is encrypted, quotas and limits:
[docs/operations/mail.md](docs/operations/mail.md).

What the next update will ask of an operator, collected until the next release:
[docs/operations/next-update.md](docs/operations/next-update.md).

What to raise for more than about 50 active mailboxes:
[docs/operations/larger-server.md](docs/operations/larger-server.md).

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

The [PolyForm Strict License 1.0.0](LICENSE); see [NOTICE](NOTICE). In short
(`LICENSE` is the binding text):

- Use for noncommercial purposes only.
- No changes to the software and no new works based on it.
- Configuring the software as its documentation describes (for example
  filling in `.env`) counts as use, not as a change.
- No redistribution of the software.

For other uses, [open an issue](https://github.com/pklnx/nuntius/issues).
Third-party files and files that modify third-party code are not under that
licence; [NOTICE](NOTICE) names them and their licences.
