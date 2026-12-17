# pfsense-config-auditor

One small offline Python 3 script (standard library only) that reads an exported
pfSense `config.xml` file and writes a plain-text report of risky settings.
It does not connect to a firewall and does not change the input file.

Status: checked with static checks and synthetic fixtures only. Not tested on a
production firewall.

## Files

    pfsense_config_auditor.py     the script
    conf/auditor.conf.example     example settings
    fixtures/                     synthetic config.xml files (RFC 5737 addresses)
    tests/test_auditor.py         unittest tests on the fixtures
    samples/sample-report.txt     sample report made from fixtures/risky-config.xml
    runbook.txt                   steps to export, run and read the report
    LICENSE                       MIT

## Usage

    python3 pfsense_config_auditor.py CONFIG_XML [--config FILE] [--output FILE]

Without `--output` the report goes to standard output.

## Checks

| ID  | Severity | Finding |
|-----|----------|---------|
| F1  | HIGH     | Pass rule with protocol any, source any and destination any |
| F2  | HIGH     | Pass rule on a WAN interface with source any and destination any |
| F3  | MEDIUM   | Pass rule with a source or destination network of /8 or shorter |
| F4  | HIGH     | WAN pass rule from source any, or WAN NAT port forward, to an admin port |
| F5  | MEDIUM   | WAN pass rule that can reach the enabled web GUI or SSH |
| F6  | LOW      | Alias not used by any rule, NAT rule or other alias |
| F7  | LOW      | Disabled rule |
| F8  | LOW      | Disabled rule, or description contains "temp", "test" or "old" |
| F9  | MEDIUM/HIGH | Rule fully covered by an earlier rule on the same interface (HIGH if the action is opposite) |
| F10 | LOW      | Duplicate rule on the same interface |

## Exit codes

    0  report written, no HIGH finding
    1  report written, at least one HIGH finding
    2  input or usage error

## Secrets

Password hashes, private keys and pre-shared keys in the config are never
written to the report.

## Tests

    python3 -m py_compile pfsense_config_auditor.py
    python3 -m unittest discover -s tests -v

## Licence

MIT. See LICENSE.
