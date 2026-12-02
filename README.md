# MySQL / MariaDB CIS configuration auditor

## Quick start (standalone, no Nmap needed)

```bash
pip install -r requirements.txt
python3 mysql_cis_audit.py            # prompts for username and password
```

Or non-interactively:

```bash
python3 mysql_cis_audit.py -H 10.0.0.5 -u auditor --html report.html --json report.json
```

You must tell the tool which **edition** you are auditing (`-e/--edition`: `mysql`, `mariadb`, `percona`,
`aurora`, `rds-mariadb`, `cloudsql`, `azure`, `other`). If omitted it asks interactively; in non-interactive runs it is
required. Managed editions automatically skip OS-level checks. If the declared edition contradicts what the server
reports (e.g. you pick `mysql` but it is MariaDB), the tool warns and uses the rule set that matches the server.

The tool connects, detects **MySQL vs MariaDB** and the version, runs the CIS-based checks and prints a
report (PASS / FAIL / REVIEW / SKIPPED) with a compliance score and a fix for each finding.
`--html`, `--json` and `--text` write the report to a file. The exit code is 1 if any check FAILs.

* Run it **on the database host** to include OS-level checks (datadir/log/key permissions, daemon user,
  history files). Over the network those checks are reported as SKIPPED.
* Use an account with `SELECT` on `mysql.*`, `information_schema` and `SHOW VARIABLES` (e.g. root).

## Tested against

MySQL 5.5.62, 5.6.51, 5.7.44 and 8.4.13 (plus 8.0.46), MariaDB 10.0, 10.1, 10.2, 10.3, 10.6, 10.11, 11.4 and 11.8, Percona Server 5.7 and 8.0:
all checks run without errors on every version (checks that do not apply to a flavor/version are SKIPPED).
Use `--remote` to skip OS-level checks when connecting through a port-forward or to a container.

## Nmap NSE version

Audits a MySQL **or MariaDB** server against a CIS-style rulebase.
The flavor and version are auto-detected after login; rules adapt their SQL or are skipped per flavor.

## Setup

```bash
cp mysql-audit.nse /usr/share/nmap/scripts/
cp mysql-cis.audit /usr/share/nmap/nselib/data/
nmap --script-updatedb
```

## Usage

```bash
nmap -p 3306 --script mysql-audit \
  --script-args "mysql-audit.username=root,mysql-audit.password=secret,mysql-audit.filename=mysql-cis.audit" <target>
```

Optional: `mysql-audit.flavor=mysql|mariadb` forces the flavor instead of auto-detecting it.

## Writing rules

See the header of `mysql-cis.audit`. A `test{}` can set `flavor = "mysql"` or `"mariadb"`, and `sql` may be a function receiving `ctx` (`ctx.flavor`, `ctx.ge(major, minor, patch)`).
