# Security policy

WebAegis is a defensive tool. It reads files in directories you approve, and recorded reports you
give it. It never runs the code it reads, never sends requests to the hosts it reads about and
never uploads source anywhere.

## Use it responsibly
- Run it only on code you own or are authorized to assess.
- The bundled `fixtures/` contain planted, fictional problems and fake test values. Never deploy them.

## Deployment notes
- `webaegis serve` binds to `127.0.0.1` and requires sign-in. It refuses other addresses unless you
  pass `--allow-remote` with `--public-host`; put it behind HTTPS if you do. The Docker Compose file
  publishes the port on `127.0.0.1` only.
- The demo accounts (`ada`, `rex`, `oli`) use published demo passwords. Create your own users for
  anything but the demo.
- The workspace `staging/` folder holds copies of the source you snapshot, so protect the workspace
  like the repository itself. The database, exports and API hold no secret values: the secrets
  check records only rule, file and line.
- Keep audit checkpoints (`webaegis audit checkpoint`) somewhere other than the workspace so that
  a rebuilt audit log can be detected.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the threats considered and the controls in place.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✓ |
| 0.1.0b1 | ✗ |

## Reporting a vulnerability

Please open a private security advisory on this repository ("Security" tab → "Report a
vulnerability") instead of a public issue. Include the version, what you did and what happened.
You should get a first reply within a week.
