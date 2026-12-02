nmap -sV -p 3306 --script mysql-audit --script-args "mysql-audit.username=root,mysql-audit.password=secret,mysql-audit.filename=mysql-cis.audit" <target>
