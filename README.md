# mysql-audit: MySQL / MariaDB security audit (Nmap NSE)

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
