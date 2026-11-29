Only used with `SR_TLS_MODE=files`: put `cert.pem` (certificate + intermediate chain, covering
both SR_DOMAIN and SR_RAW_DOMAIN) and `key.pem` here. Mounted read-only into the caddy
container at /certs. The key must be readable by uid 10002 (e.g. `chmod 640` + `chgrp 10002`).
Everything except this README is git-ignored.
