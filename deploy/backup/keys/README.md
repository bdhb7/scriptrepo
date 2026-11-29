Put the **public** key(s) used to encrypt backups here if you prefer files over the
`BACKUP_AGE_RECIPIENTS` variable (e.g. `recipients.txt`, one age public key per line, or an
exported GPG public key `backup.asc`).

The **private** key must NOT live on the server. Copy it here (or pass it via `-v`) only
temporarily, when restoring. Everything in this directory except this README is git-ignored.
