# SPF and DMARC check

Lint SPF mechanisms, direct DNS lookup budgets and DMARC policy tags offline.

## Input and scope

Provide one unquoted TXT value per line. Blank lines and # comments are skipped. The limit is ten direct terms per SPF record, including redirect. Nested policies, macros, DNS answers and zone file syntax are outside scope. Use v=DMARC1 followed by p. Optional rua supports comma-separated mailto URIs. Unknown DMARC extensions are ignored.

## Workflow

Set path to one file in the checkout. The errors output counts findings. Exit code 0 means success, 1 means findings or unreadable input. Requires Bash and Python 3.10+ on the runner. No packages or network access required for validation.

```yaml
name: Validate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: blureshot/spf-dmarc-check-action@v1
        id: audit
        with:
          path: data/input.txt
```

## Local check

```sh
python3 check.py tests/sample.txt
python3 -m unittest discover -s tests -v
```

## Reference

[Bulko](https://bulko.io/) | [Usage guide](https://blureshot.github.io/spf-dmarc-check-action/)

MIT license. See [LICENSE](LICENSE).
