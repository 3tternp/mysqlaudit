#!/usr/bin/env python3
"""MySQL / MariaDB CIS-based configuration auditor.

Enter a username and password; the tool connects, detects whether the server
is MySQL or MariaDB, runs the CIS-based checks and writes a report
(console + optional HTML / JSON / text file).

    python3 mysql_cis_audit.py                      # prompts for everything
    python3 mysql_cis_audit.py -u root -H 127.0.0.1 --html report.html

OS-level checks (file permissions, daemon user, history files...) only run
when the audit is executed on the database host itself; otherwise they are
reported as SKIPPED.
"""
import argparse
import datetime
import getpass
import glob
import html
import json
import os
import pwd
import re
import socket
import stat
import sys

try:
    import pymysql
except ImportError:
    sys.exit("PyMySQL is required:  pip install pymysql")

PASS, FAIL, REVIEW, SKIP, ERROR = "PASS", "FAIL", "REVIEW", "SKIPPED", "ERROR"
SYSTEM_USERS = ("root", "mysql.sys", "mysql.session", "mysql.infoschema",
                "mariadb.sys", "debian-sys-maint", "mysql", "percona.telemetry")


# --------------------------------------------------------------------- core
# Editions the user can declare. "family" selects which rule set applies.
EDITIONS = {
    "mysql":   ("MySQL (Oracle / community)", "mysql", False),
    "mariadb": ("MariaDB", "mariadb", False),
    "percona": ("Percona Server for MySQL", "mysql", False),
    "aurora":  ("Amazon Aurora MySQL / RDS for MySQL (managed)", "mysql", True),
    "rds-mariadb": ("Amazon RDS for MariaDB (managed)", "mariadb", True),
    "cloudsql": ("Google Cloud SQL for MySQL (managed)", "mysql", True),
    "azure":   ("Azure Database for MySQL (managed)", "mysql", True),
    "other":   ("Other MySQL-compatible server", "mysql", False),
}


def detect_edition(version, comment):
    low = (version + " " + (comment or "")).lower()
    if "mariadb" in low:
        return "mariadb"
    if "percona" in low:
        return "percona"
    return "mysql"


def ask_edition():
    print("Which database edition are you auditing?")
    keys = list(EDITIONS)
    for i, k in enumerate(keys, 1):
        print(f"  {i}) {k:<12} {EDITIONS[k][0]}")
    while True:
        a = input(f"Edition [1-{len(keys)} or name]: ").strip().lower()
        if a in EDITIONS:
            return a
        if a.isdigit() and 1 <= int(a) <= len(keys):
            return keys[int(a) - 1]
        print("  invalid choice")


class Ctx:
    def __init__(self, conn, local, edition):
        self.conn = conn
        self.local = local
        self.edition_requested = edition
        self.warnings = []
        self._vars = {}
        self.version_string, self.comment = self.query("SELECT @@version, @@version_comment")[0]
        m = re.match(r"(?:5\.5\.5-)?(\d+)\.(\d+)\.(\d+)", self.version_string)
        self.version = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
        low = (self.version_string + " " + (self.comment or "")).lower()
        self.edition_detected = detect_edition(self.version_string, self.comment)
        label, family, managed = EDITIONS[edition]
        detected_family = "mariadb" if self.edition_detected == "mariadb" else "mysql"
        if family != detected_family:
            self.warnings.append(
                f"You declared edition '{edition}' but the server identifies as "
                f"{self.edition_detected} ({self.version_string}); using the {self.edition_detected} rule set.")
            family = detected_family
            edition = self.edition_detected  # report what was actually audited
            label = EDITIONS[edition][0]
        elif edition in ("mysql", "percona") and self.edition_detected != edition:
            self.warnings.append(f"Declared edition '{edition}' differs from detected '{self.edition_detected}'.")
        self.managed = managed
        self.mariadb = family == "mariadb"
        self.edition = edition
        self.flavor = label

    def ge(self, *v):
        return self.version >= tuple(v)

    def query(self, sql, args=None):
        with self.conn.cursor() as cur:
            cur.execute(sql, args)
            return list(cur.fetchall())

    def var(self, name, default=None):
        """Global/session variable value (string) or default if absent."""
        if name not in self._vars:
            rows = self.query("SHOW GLOBAL VARIABLES WHERE Variable_name = %s", (name,))
            self._vars[name] = rows[0][1] if rows else None
        v = self._vars[name]
        return default if v is None else v

    def users(self, sql):
        return [f"{u}@{h}" for u, h, *_ in self.query(sql)]


CHECKS = []


def check(cid, title, section, level="Scored", remediation="", os_level=False):
    def deco(fn):
        CHECKS.append(dict(id=cid, title=title, section=section, level=level,
                           remediation=remediation, fn=fn, os_level=os_level))
        return fn
    return deco


def res(status, detail=None):
    return status, ([detail] if isinstance(detail, str) else (detail or []))


def ok(cond, detail=None):
    return res(PASS if cond else FAIL, detail)


# ------------------------------------------------------------ OS helpers
def _mode(path):
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return None


def _owner(path):
    try:
        return pwd.getpwuid(os.stat(path).st_uid).pw_name
    except (OSError, KeyError):
        return None


def _perm_check(ctx, paths, max_mode, label):
    """Every path must be owned by mysql and have no bits beyond max_mode."""
    bad, seen = [], 0
    for p in paths:
        if not p or not os.path.exists(p):
            continue
        seen += 1
        m, o = _mode(p), _owner(p)
        if m is None:
            continue
        if (m & ~max_mode) or o not in ("mysql", "mariadb"):
            bad.append(f"{p} mode={oct(m)} owner={o}")
    if not seen:
        return res(REVIEW, f"{label}: file not found / not configured")
    return ok(not bad, bad or f"{label}: permissions OK")


# =========================================================== 1. OS level
SEC_OS = "1. Operating System"


@check("1.1", "Databases are on a non-system partition", SEC_OS,
       remediation="Move datadir to a dedicated partition.", os_level=True)
def _(ctx):
    d = ctx.var("datadir")
    if not d or not os.path.isdir(d):
        return res(REVIEW, f"datadir={d} not readable")
    return ok(os.stat(d).st_dev != os.stat("/").st_dev, f"datadir={d}")


@check("1.2", "Dedicated least-privileged account runs the daemon", SEC_OS,
       remediation="Run mysqld as a dedicated non-root user.", os_level=True)
def _(ctx):
    users = set()
    for p in glob.glob("/proc/[0-9]*/comm"):
        try:
            if open(p).read().strip() in ("mysqld", "mariadbd"):
                # real UID from status (the /proc file owner is root for non-dumpable processes)
                for line in open(os.path.dirname(p) + "/status"):
                    if line.startswith("Uid:"):
                        users.add(pwd.getpwuid(int(line.split()[1])).pw_name)
        except (OSError, KeyError, ValueError):
            pass
    if not users:
        return res(REVIEW, "mysqld process not visible")
    return ok("root" not in users, f"running as: {', '.join(sorted(users))}")


@check("1.3", "MySQL command history is disabled", SEC_OS,
       remediation="Remove .mysql_history files and symlink them to /dev/null.", os_level=True)
def _(ctx):
    bad = [p for p in glob.glob("/home/*/.mysql_history") + ["/root/.mysql_history"]
           if os.path.exists(p) and os.path.realpath(p) != "/dev/null"]
    return ok(not bad, bad)


@check("1.4", "MYSQL_PWD is not in use in running processes", SEC_OS,
       remediation="Do not pass passwords through MYSQL_PWD.", os_level=True)
def _(ctx):
    bad = []
    for p in glob.glob("/proc/[0-9]*/environ"):
        try:
            if b"MYSQL_PWD=" in open(p, "rb").read():
                bad.append(p)
        except OSError:
            pass
    return ok(not bad, bad)


@check("1.5", "Interactive login is disabled for the mysql account", SEC_OS,
       remediation="Set the mysql user's shell to /bin/false or /sbin/nologin.", os_level=True)
def _(ctx):
    for name in ("mysql", "mariadb"):
        try:
            sh = pwd.getpwnam(name).pw_shell
            return ok(sh.endswith(("/false", "/nologin")), f"{name} shell={sh}")
        except KeyError:
            continue
    return res(REVIEW, "no mysql/mariadb OS user found")


@check("1.6", "MYSQL_PWD is not set in user profiles", SEC_OS,
       remediation="Remove MYSQL_PWD from shell profiles.", os_level=True)
def _(ctx):
    bad = []
    for p in glob.glob("/home/*/.bashrc") + glob.glob("/home/*/.profile") + glob.glob("/home/*/.bash_profile"):
        try:
            if "MYSQL_PWD" in open(p, errors="ignore").read():
                bad.append(p)
        except OSError:
            pass
    return ok(not bad, bad)


@check("1.7", "datadir has appropriate permissions (700, owned by mysql)", SEC_OS,
       remediation="chmod 700 <datadir>; chown mysql:mysql <datadir>", os_level=True)
def _(ctx):
    return _perm_check(ctx, [ctx.var("datadir", "").rstrip("/")], 0o700, "datadir")


@check("1.8", "Binary log files have appropriate permissions", SEC_OS,
       remediation="chmod 660 and own by mysql.", os_level=True)
def _(ctx):
    base = ctx.var("log_bin_basename")
    if not base:
        return res(REVIEW, "binary logging is not enabled")
    return _perm_check(ctx, glob.glob(base + ".*"), 0o660, "binary logs")


@check("1.9", "log_error file has appropriate permissions", SEC_OS,
       remediation="chmod 600/640 and own by mysql.", os_level=True)
def _(ctx):
    return _perm_check(ctx, [ctx.var("log_error")], 0o640, "log_error")


@check("1.10", "slow query log file has appropriate permissions", SEC_OS,
       remediation="chmod 660 and own by mysql.", os_level=True)
def _(ctx):
    return _perm_check(ctx, [ctx.var("slow_query_log_file")], 0o660, "slow_query_log_file")


@check("1.11", "general log file has appropriate permissions", SEC_OS,
       remediation="chmod 660 and own by mysql.", os_level=True)
def _(ctx):
    return _perm_check(ctx, [ctx.var("general_log_file")], 0o660, "general_log_file")


@check("1.12", "SSL key file has appropriate permissions", SEC_OS,
       remediation="chmod 400 <ssl_key>; chown mysql:mysql <ssl_key>", os_level=True)
def _(ctx):
    return _perm_check(ctx, [ctx.var("ssl_key")], 0o400, "ssl_key")


@check("1.13", "Plugin directory has appropriate permissions", SEC_OS,
       remediation="chmod 755 and own by mysql (or root).", os_level=True)
def _(ctx):
    d = ctx.var("plugin_dir", "").rstrip("/")
    if not d or not os.path.isdir(d):
        return res(REVIEW, f"plugin_dir={d} not readable")
    m = _mode(d)
    return ok(m is not None and not (m & 0o022), f"{d} mode={oct(m)}")


# ======================================================== 2. Installation
SEC_INST = "2. Installation and Planning"


@check("2.1", "Server version is supported and patched", SEC_INST, level="Not Scored",
       remediation="Upgrade to a currently supported release with latest security patches.")
def _(ctx):
    return res(REVIEW, f"{ctx.flavor} {ctx.version_string} - verify this release is still supported")


@check("2.2", "The 'test' database is not installed", SEC_INST,
       remediation="DROP DATABASE test;")
def _(ctx):
    return ok(not ctx.query("SHOW DATABASES LIKE 'test'"))


@check("2.3", "local_infile is disabled", SEC_INST,
       remediation="Set local_infile=0 in the [mysqld] section.")
def _(ctx):
    v = ctx.var("local_infile")
    return ok(v in ("OFF", "0"), f"local_infile={v}")


@check("2.4", "mysqld is not started with --skip-grant-tables", SEC_INST,
       remediation="Remove skip-grant-tables from the configuration.")
def _(ctx):
    v = ctx.var("skip_grant_tables", "OFF")
    return ok(v in ("OFF", "0"), f"skip_grant_tables={v}")


@check("2.5", "Symbolic links are disabled", SEC_INST,
       remediation="Set skip_symbolic_links=YES.")
def _(ctx):
    v = ctx.var("have_symlink")
    if v is None:
        v = ctx.var("symbolic_links")
        if v is None:
            return res(REVIEW, "have_symlink not exposed by this server")
        return ok(v in ("OFF", "0", "NO"), f"symbolic_links={v}")
    return ok(v == "DISABLED", f"have_symlink={v}")


@check("2.6", "daemon_memcached plugin is disabled", SEC_INST,
       remediation="UNINSTALL PLUGIN daemon_memcached;")
def _(ctx):
    if ctx.mariadb:
        return res(SKIP, "MySQL-only plugin")
    return ok(not ctx.query("SELECT 1 FROM information_schema.plugins WHERE PLUGIN_NAME='daemon_memcached'"))


@check("2.7", "secure_file_priv is not empty", SEC_INST,
       remediation="Set secure_file_priv to a dedicated directory.")
def _(ctx):
    rows = ctx.query("SHOW GLOBAL VARIABLES WHERE Variable_name='secure_file_priv'")
    if not rows:
        return res(REVIEW, "secure_file_priv not available on this version")
    return ok(rows[0][1] != "", f"secure_file_priv={rows[0][1]!r}")


@check("2.8", "sql_mode contains STRICT_ALL_TABLES or STRICT_TRANS_TABLES", SEC_INST,
       remediation="SET GLOBAL sql_mode = 'STRICT_ALL_TABLES,...' and persist it.")
def _(ctx):
    m = ctx.var("sql_mode", "")
    return ok("STRICT_ALL_TABLES" in m or "STRICT_TRANS_TABLES" in m, f"sql_mode={m}")


@check("2.9", "sql_mode contains NO_AUTO_CREATE_USER", SEC_INST,
       remediation="Add NO_AUTO_CREATE_USER to sql_mode.")
def _(ctx):
    if not ctx.mariadb and ctx.ge(8, 0, 0):
        return res(SKIP, "removed in MySQL 8.0 (always enforced)")
    m = ctx.var("sql_mode", "")
    return ok("NO_AUTO_CREATE_USER" in m, f"sql_mode={m}")


# ======================================================== 3. Privileges
SEC_PRIV = "3. Privileges"


@check("3.1", "Only administrative users have full access to mysql database", SEC_PRIV,
       remediation="Revoke privileges on mysql.* from non-admin users.")
def _(ctx):
    bad = ctx.users("SELECT user, host FROM mysql.db WHERE db='mysql' AND (Select_priv='Y' OR Insert_priv='Y' "
                    "OR Update_priv='Y' OR Delete_priv='Y' OR Create_priv='Y' OR Drop_priv='Y')")
    bad += ctx.users("SELECT user, host FROM mysql.user WHERE (Select_priv='Y' OR Insert_priv='Y' OR Update_priv='Y' "
                     "OR Delete_priv='Y' OR Create_priv='Y' OR Drop_priv='Y') AND user NOT IN (%s)"
                     % ",".join("'%s'" % u for u in SYSTEM_USERS))
    return ok(not bad, bad and ["Verify these users are administrators:"] + sorted(set(bad)))


def _priv(cid, col, name):
    @check(cid, f"{col.lower()} is not 'Y' for non-administrative users", SEC_PRIV,
           remediation=f"REVOKE {name} ON *.* FROM '<user>'@'<host>';")
    def _(ctx):
        bad = ctx.users(f"SELECT user, host FROM mysql.user WHERE {col}='Y' AND user NOT IN (%s)"
                        % ",".join("'%s'" % u for u in SYSTEM_USERS))
        return ok(not bad, bad and [f"Users holding {name}:"] + bad)


_priv("3.2", "File_priv", "FILE")
_priv("3.3", "Process_priv", "PROCESS")
_priv("3.4", "Super_priv", "SUPER")
_priv("3.5", "Shutdown_priv", "SHUTDOWN")
_priv("3.6", "Create_user_priv", "CREATE USER")
_priv("3.7", "Grant_priv", "GRANT OPTION")


@check("3.8", "repl_slave_priv is only held by replication users", SEC_PRIV,
       remediation="REVOKE REPLICATION SLAVE ON *.* FROM '<user>'@'<host>';")
def _(ctx):
    bad = ctx.users("SELECT user, host FROM mysql.user WHERE Repl_slave_priv='Y'")
    return res(REVIEW, ["Verify these are replication accounts:"] + bad) if bad else res(PASS)


@check("3.9", "DML/DDL grants are limited to specific databases", SEC_PRIV,
       remediation="Grant on specific schemas rather than *.* or %.")
def _(ctx):
    rows = ctx.query("SELECT user, host, db FROM mysql.db WHERE db IN ('*','%') AND (Select_priv='Y' OR "
                     "Insert_priv='Y' OR Update_priv='Y' OR Delete_priv='Y' OR Create_priv='Y' OR "
                     "Drop_priv='Y' OR Alter_priv='Y')")
    return ok(not rows, [f"{u}@{h} on {d}" for u, h, d in rows])


# ========================================================== 4. Auditing
SEC_LOG = "4. Auditing and Logging"


@check("4.1", "log_error is not empty", SEC_LOG,
       remediation="Set log_error to a file path.")
def _(ctx):
    v = ctx.var("log_error")
    return ok(bool(v), f"log_error={v!r}")


@check("4.2", "Log files are on a non-system partition", SEC_LOG,
       remediation="Place logs on a dedicated partition.", os_level=True)
def _(ctx):
    base = ctx.var("log_bin_basename") or ctx.var("log_error")
    if not base or not os.path.exists(os.path.dirname(base)):
        return res(REVIEW, "log location not readable")
    return ok(os.stat(os.path.dirname(base)).st_dev != os.stat("/").st_dev, base)


@check("4.3", "Log verbosity is not minimal", SEC_LOG,
       remediation="MySQL: log_error_verbosity=2 or 3. MariaDB: log_warnings=2.")
def _(ctx):
    if ctx.mariadb or not ctx.ge(5, 7, 0):
        v = ctx.var("log_warnings")  # MariaDB and MySQL < 5.7 have no log_error_verbosity
        return ok(v is not None and int(v) >= 2, f"log_warnings={v}")
    v = ctx.var("log_error_verbosity")
    if v is None:
        return res(REVIEW, "log_error_verbosity not available")
    return ok(int(v) >= 2, f"log_error_verbosity={v}")


@check("4.4", "An audit plugin is active", SEC_LOG, level="Not Scored",
       remediation="MariaDB: INSTALL SONAME 'server_audit'. MySQL: enable audit_log.")
def _(ctx):
    rows = ctx.query("SELECT PLUGIN_NAME FROM information_schema.plugins WHERE PLUGIN_STATUS='ACTIVE' "
                     "AND PLUGIN_NAME IN ('server_audit','audit_log','audit_log_filter','SERVER_AUDIT')")
    return ok(bool(rows), [r[0] for r in rows] or "No active audit plugin")


# ===================================================== 5. Authentication
SEC_AUTH = "5. Authentication"


@check("5.1", "Passwords are set for all accounts", SEC_AUTH,
       remediation="ALTER USER '<user>'@'<host>' IDENTIFIED BY '<strong password>';")
def _(ctx):
    if ctx.mariadb:
        sql = ("SELECT user, host FROM mysql.user WHERE (Password='' OR Password IS NULL) "
               "AND (plugin='' OR plugin='mysql_native_password') "
               "AND NOT (user='mariadb.sys' OR user='mysql')")
    elif ctx.ge(5, 7, 6):
        sql = ("SELECT user, host FROM mysql.user WHERE authentication_string='' "
               "AND plugin NOT IN ('auth_socket','unix_socket') AND account_locked<>'Y'")
    else:
        sql = "SELECT user, host FROM mysql.user WHERE password=''"
    bad = ctx.users(sql)
    return ok(not bad, bad and ["Accounts without a password:"] + bad)


@check("5.2", "default_password_lifetime is <= 90", SEC_AUTH,
       remediation="SET PERSIST default_password_lifetime = 90;")
def _(ctx):
    v = ctx.var("default_password_lifetime")
    if v is None:
        return res(REVIEW, "default_password_lifetime not available (use per-account PASSWORD EXPIRE INTERVAL)")
    return ok(0 < int(v) <= 90, f"default_password_lifetime={v}")


@check("5.3", "Password complexity is enforced", SEC_AUTH,
       remediation="MySQL: validate_password. MariaDB: simple_password_check or cracklib_password_check.")
def _(ctx):
    if ctx.mariadb:
        rows = ctx.query("SELECT PLUGIN_NAME FROM information_schema.plugins WHERE PLUGIN_STATUS='ACTIVE' "
                         "AND PLUGIN_NAME IN ('simple_password_check','cracklib_password_check')")
        return ok(bool(rows), [r[0] for r in rows] or "No password-check plugin active")
    rows = ctx.query("SHOW VARIABLES LIKE 'validate_password%'")
    return ok(bool(rows), f"{len(rows)} validate_password settings")


@check("5.4", "No users have wildcard hostnames", SEC_AUTH,
       remediation="Recreate the account bound to a specific host.")
def _(ctx):
    bad = ctx.users("SELECT user, host FROM mysql.user WHERE host='%'")
    return ok(not bad, bad and ["Users with host '%':"] + bad)


@check("5.5", "No anonymous accounts exist", SEC_AUTH,
       remediation="DROP USER ''@'<host>';")
def _(ctx):
    bad = ctx.users("SELECT user, host FROM mysql.user WHERE user=''")
    return ok(not bad, bad)


@check("5.6", "No account uses the old pre-4.1 password hashing", SEC_AUTH,
       remediation="Set old_passwords=0 and reset affected passwords.")
def _(ctx):
    bad = []
    if ctx.mariadb:
        bad = ctx.users("SELECT user, host FROM mysql.user WHERE plugin='mysql_old_password'")
    v = ctx.var("old_passwords", "0")
    return ok(not bad and v in ("0", "OFF"), bad + [f"old_passwords={v}"])


# ============================================================ 6. Network
SEC_NET = "6. Network / Replication"


@check("6.1", "have_ssl is YES", SEC_NET,
       remediation="Configure ssl_ca, ssl_cert and ssl_key.")
def _(ctx):
    v = ctx.var("have_ssl") or ctx.var("have_openssl")
    if v is None:  # have_ssl was removed in MySQL 8.4
        try:
            rows = ctx.query("SELECT VALUE FROM performance_schema.tls_channel_status "
                             "WHERE CHANNEL='mysql_main' AND PROPERTY='Enabled'")
        except pymysql.Error:
            rows = []
        if rows:
            return ok(rows[0][0] == "Yes", f"TLS enabled on main channel: {rows[0][0]}")
        return res(REVIEW, "have_ssl not exposed; check ssl_* variables")
    return ok(v == "YES", f"have_ssl={v}")


@check("6.2", "Remote users are required to use SSL", SEC_NET,
       remediation="ALTER USER '<user>'@'<host>' REQUIRE SSL;")
def _(ctx):
    bad = ctx.users("SELECT user, host FROM mysql.user WHERE host NOT IN ('::1','127.0.0.1','localhost') "
                    "AND (ssl_type IS NULL OR ssl_type='')")
    return ok(not bad, bad and ["Remote users not requiring SSL:"] + bad)


@check("6.3", "Replication verifies the master's SSL certificate", SEC_NET,
       remediation="CHANGE MASTER TO MASTER_SSL_VERIFY_SERVER_CERT=1;")
def _(ctx):
    if ctx.mariadb:
        return res(REVIEW, "MariaDB: run SHOW SLAVE STATUS and verify Master_SSL_Verify_Server_Cert=Yes")
    try:
        rows = ctx.query("SELECT ssl_verify_server_cert FROM mysql.slave_master_info")
    except pymysql.Error:
        return res(SKIP, "replication tables not available")
    if not rows:
        return res(SKIP, "replication is not configured")
    return ok(all(str(r[0]) == "1" for r in rows))


@check("6.4", "master_info_repository is TABLE", SEC_NET,
       remediation="Set master_info_repository=TABLE.")
def _(ctx):
    if ctx.mariadb:
        return res(SKIP, "not applicable to MariaDB")
    v = ctx.var("master_info_repository")
    return res(SKIP, "not available on this version (added in 5.6, removed in 8.0.23)") if v is None else ok(v == "TABLE", f"{v}")


@check("6.5", "Replication users do not have SUPER or wildcard hosts", SEC_NET,
       remediation="Create a dedicated replication user with only REPLICATION SLAVE.")
def _(ctx):
    bad = ctx.users("SELECT user, host FROM mysql.user WHERE user='repl' AND (Super_priv='Y' OR host='%')")
    return ok(not bad, bad)


@check("6.6", "skip_name_resolve is enabled", SEC_NET, level="Not Scored",
       remediation="Set skip_name_resolve=ON.")
def _(ctx):
    v = ctx.var("skip_name_resolve")
    return ok(v in ("ON", "1"), f"skip_name_resolve={v}")


# ------------------------------------------------------------------ runner
def run_checks(ctx):
    results = []
    for c in CHECKS:
        if c["os_level"] and not ctx.local:
            status, detail = SKIP, ["OS-level check: run the auditor on the database host"]
        else:
            try:
                status, detail = c["fn"](ctx)
            except pymysql.Error as e:
                status, detail = ERROR, [f"SQL error: {e}"]
            except Exception as e:  # keep auditing even if one check breaks
                status, detail = ERROR, [f"{type(e).__name__}: {e}"]
        results.append(dict(id=c["id"], title=c["title"], section=c["section"], level=c["level"],
                            status=status, detail=detail,
                            remediation=c["remediation"] if status in (FAIL, REVIEW) else ""))
    return results


def summarize(results):
    s = {k: 0 for k in (PASS, FAIL, REVIEW, SKIP, ERROR)}
    for r in results:
        s[r["status"]] += 1
    scored = s[PASS] + s[FAIL]
    s["score"] = round(100.0 * s[PASS] / scored, 1) if scored else 0.0
    return s


# --------------------------------------------------------------- reporting
COLORS = {PASS: "\033[32m", FAIL: "\033[31m", REVIEW: "\033[33m", SKIP: "\033[90m", ERROR: "\033[35m"}


def render_text(meta, results, summary, color=False):
    def c(status):
        return f"{COLORS[status]}{status:<7}\033[0m" if color else f"{status:<7}"
    out = ["=" * 78, "MySQL / MariaDB CIS Configuration Audit", "=" * 78,
           f"Target   : {meta['target']}", f"Edition  : {meta['flavor']} (detected: {meta['detected']})",
           f"Version  : {meta['version']}",
           f"Account  : {meta['user']}", f"Date     : {meta['date']}",
           f"Mode     : {'local (OS checks included)' if meta['local'] else 'remote (OS checks skipped)'}", ""]
    section = None
    for r in results:
        if r["section"] != section:
            section = r["section"]
            out += ["", section, "-" * len(section)]
        out.append(f"[{c(r['status'])}] {r['id']:<5} {r['title']}")
        for d in r["detail"]:
            out.append(f"           {d}")
        if r["remediation"]:
            out.append(f"           Fix: {r['remediation']}")
    out += ["", "=" * 78,
            f"PASS {summary[PASS]}  FAIL {summary[FAIL]}  REVIEW {summary[REVIEW]}  "
            f"SKIPPED {summary[SKIP]}  ERROR {summary[ERROR]}",
            f"Compliance score (PASS / scored): {summary['score']}%", "=" * 78]
    return "\n".join(out)


def render_html(meta, results, summary):
    colors = {PASS: "#1a7f37", FAIL: "#cf222e", REVIEW: "#9a6700", SKIP: "#6e7781", ERROR: "#8250df"}
    rows, section = [], None
    for r in results:
        if r["section"] != section:
            section = r["section"]
            rows.append(f"<tr class='sec'><td colspan='4'>{html.escape(section)}</td></tr>")
        det = "".join(f"<div>{html.escape(d)}</div>" for d in r["detail"])
        if r["remediation"]:
            det += f"<div class='fix'>Fix: {html.escape(r['remediation'])}</div>"
        rows.append(f"<tr><td>{r['id']}</td><td>{html.escape(r['title'])}<br><small>{r['level']}</small></td>"
                    f"<td style='color:{colors[r['status']]};font-weight:600'>{r['status']}</td><td>{det}</td></tr>")
    return f"""<!doctype html><meta charset="utf-8"><title>MySQL CIS Audit</title>
<style>body{{font:14px system-ui,sans-serif;margin:2rem;color:#1f2328}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #d0d7de;padding:6px 10px;vertical-align:top;text-align:left}}.sec td{{background:#f6f8fa;font-weight:600}}
.fix{{color:#57606a;font-style:italic}}.cards span{{display:inline-block;margin-right:1.2rem;font-size:1.1rem}}</style>
<h1>MySQL / MariaDB CIS Configuration Audit</h1>
<p>Target <b>{html.escape(meta['target'])}</b> &middot; {html.escape(meta['flavor'])} (detected: {html.escape(meta['detected'])}) {html.escape(meta['version'])}
&middot; account <b>{html.escape(meta['user'])}</b> &middot; {meta['date']}</p>
<p class="cards"><span style="color:{colors[PASS]}">PASS {summary[PASS]}</span>
<span style="color:{colors[FAIL]}">FAIL {summary[FAIL]}</span>
<span style="color:{colors[REVIEW]}">REVIEW {summary[REVIEW]}</span>
<span style="color:{colors[SKIP]}">SKIPPED {summary[SKIP]}</span>
<span><b>Score {summary['score']}%</b></span></p>
<table><tr><th>ID</th><th>Check</th><th>Status</th><th>Details</th></tr>{''.join(rows)}</table>"""


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="MySQL/MariaDB CIS configuration auditor")
    ap.add_argument("-u", "--user", help="database username (prompted if omitted)")
    ap.add_argument("-p", "--password", help="password (prompted if omitted; prefer the prompt)")
    ap.add_argument("-H", "--host", default="127.0.0.1")
    ap.add_argument("-P", "--port", type=int, default=3306)
    ap.add_argument("-S", "--socket", help="unix socket path (local connection)")
    ap.add_argument("--ssl-ca", help="CA file to connect over TLS")
    ap.add_argument("--html", metavar="FILE", help="write an HTML report")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report")
    ap.add_argument("--text", metavar="FILE", help="write a plain-text report")
    ap.add_argument("-e", "--edition", choices=list(EDITIONS), type=str.lower,
                    help="database edition being audited (asked interactively if omitted): "
                         + ", ".join(EDITIONS))
    ap.add_argument("--remote", action="store_true", help="treat the server as remote (skip OS-level checks)\n                  e.g. when connecting to a container or port-forward")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    user = args.user or input("MySQL username: ").strip()
    password = args.password if args.password is not None else getpass.getpass("MySQL password: ")

    edition = args.edition
    if edition is None:
        if sys.stdin.isatty():
            edition = ask_edition()
        else:
            sys.exit("Database edition is required: pass --edition " + "|".join(EDITIONS))

    kw = dict(user=user, password=password, connect_timeout=10, read_timeout=30)
    if args.socket:
        kw["unix_socket"] = args.socket
    else:
        kw.update(host=args.host, port=args.port)
    if args.ssl_ca:
        kw["ssl"] = {"ca": args.ssl_ca}
    try:
        conn = pymysql.connect(**kw)
    except pymysql.Error as e:
        msg = f"Connection failed: {e}"
        if e.args and e.args[0] == 1698:
            msg += ("\n\nThis account authenticates through the Unix socket (unix_socket / auth_socket), so a password"
                    "\nover TCP is refused. Either:"
                    "\n  1) run as the OS root user over the socket:"
                    "\n       sudo python3 mysql_cis_audit.py -S /run/mysqld/mysqld.sock -u root -e <edition>"
                    "\n     (socket path: `mysql -e \"SELECT @@socket\"`; commonly /run/mysqld/mysqld.sock or /var/run/mysqld/mysqld.sock)"
                    "\n  2) or create a dedicated audit account that uses a password:"
                    "\n       CREATE USER 'auditor'@'localhost' IDENTIFIED BY '<password>';"
                    "\n       GRANT SELECT ON mysql.* TO 'auditor'@'localhost';"
                    "\n       GRANT SHOW DATABASES, PROCESS ON *.* TO 'auditor'@'localhost';")
        elif e.args and e.args[0] == 1045:
            msg += "\n\nWrong username/password, or the account is not allowed from this host."
        sys.exit(msg)

    local = not args.remote and (bool(args.socket) or args.host in ("127.0.0.1", "localhost", "::1", socket.gethostname()))
    ctx = Ctx(conn, local and not EDITIONS[edition][2], edition)
    for w in ctx.warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    results = run_checks(ctx)
    summary = summarize(results)
    meta = dict(target=args.socket or f"{args.host}:{args.port}", flavor=ctx.flavor, edition=edition,
                detected=ctx.edition_detected, warnings=ctx.warnings,
                version=ctx.version_string, user=user, local=ctx.local,
                date=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    print(render_text(meta, results, summary, color=sys.stdout.isatty() and not args.no_color))
    if args.text:
        open(args.text, "w").write(render_text(meta, results, summary))
    if args.html:
        open(args.html, "w").write(render_html(meta, results, summary))
    if args.json:
        json.dump(dict(meta=meta, summary=summary, results=results), open(args.json, "w"), indent=2)
    conn.close()
    sys.exit(1 if summary[FAIL] else 0)


if __name__ == "__main__":
    main()
