description = [[
Audit MySQL / MariaDB database server (CIS-style rulebase).

The server flavor (MySQL, MariaDB, ...) and version are detected after login
and handed to the rulebase so each rule can adapt its SQL and checks, or be
restricted to one flavor.
]]


---
-- @usage
-- nmap -p 3306 --script mysql-audit --script-args "mysql-audit.username='root', \
-- 	mysql-audit.password='foobar',mysql-audit.filename='nselib/data/mysql-cis.audit'"
--
-- @args mysql-audit.username the username with which to connect to the database
-- @args mysql-audit.password the password with which to connect to the database
-- @args mysql-audit.filename the name of the file containing the audit rulebase
--                            (defaults to nselib/data/mysql-cis.audit, then ./mysql-cis.audit)
-- @args mysql-audit.flavor   optionally force the flavor: mysql or mariadb (default: auto-detect)
--
-- @output
-- PORT     STATE SERVICE
-- 3306/tcp open  mysql
-- | mysql-audit: 
-- |   CIS MySQL/MariaDB Benchmarks (MariaDB 10.6.12)
-- |       3.1: Skip symbolic links => SUCCESS
-- |       3.2: Logs not on system partition => FAIL
-- |       3.2: Logs not on database partition => FAIL
-- |       4.1: Supported version of MySQL => REVIEW
-- |         Version: 5.1.54-1ubuntu4
-- |       4.4: Remove test database => SUCCESS
-- |       4.5: Change admin account name => FAIL
-- |       4.7: Verify Secure Password Hashes => SUCCESS
-- |       4.9: Wildcards in user hostname => FAIL
-- |         The following users were found with wildcards in hostname
-- |           root
-- |           super
-- |           super2
-- |       4.10: No blank passwords => SUCCESS
-- |       4.11: Anonymous account => SUCCESS
-- |       5.1: Access to mysql database => REVIEW
-- |         Verify the following users that have access to the MySQL database
-- |           user              host
-- |           root              localhost
-- |           root              patrik-11
-- |           root              127.0.0.1
-- |           debian-sys-maint  localhost
-- |           root              %
-- |           super             %
-- |       5.2: Do not grant FILE privileges to non Admin users => FAIL
-- |         The following users were found having the FILE privilege
-- |           debian-sys-maint
-- |           super
-- |           super2
-- |       5.3: Do not grant PROCESS privileges to non Admin users => FAIL
-- |         The following users were found having the PROCESS privilege
-- |           debian-sys-maint
-- |           super
-- |       5.4: Do not grant SUPER privileges to non Admin users => FAIL
-- |         The following users were found having the SUPER privilege
-- |           debian-sys-maint
-- |           super
-- |       5.5: Do not grant SHUTDOWN privileges to non Admin users => FAIL
-- |         The following users were found having the SHUTDOWN privilege
-- |           debian-sys-maint
-- |           super
-- |       5.6: Do not grant CREATE USER privileges to non Admin users => FAIL
-- |         The following users were found having the CREATE USER privilege
-- |           debian-sys-maint
-- |           super
-- |       5.7: Do not grant RELOAD privileges to non Admin users => FAIL
-- |         The following users were found having the RELOAD privilege
-- |           debian-sys-maint
-- |           super
-- |       5.8: Do not grant GRANT privileges to non Admin users => FAIL
-- |         The following users were found having the GRANT privilege
-- |           debian-sys-maint
-- |       6.2: Disable Load data local => FAIL
-- |       6.3: Disable old password hashing => SUCCESS
-- |       6.4: Safe show database => FAIL
-- |       6.5: Secure auth => FAIL
-- |       6.6: Grant tables => FAIL
-- |       6.7: Skip merge => FAIL
-- |       6.8: Skip networking => FAIL
-- |       6.9: Safe user create => FAIL
-- |       6.10: Skip symbolic links => FAIL
-- |       
-- |_      The audit was performed using the db-account: root

-- Version 0.2
-- Created 05/29/2011 - v0.1 - created by Patrik Karlsson <patrik@cqure.net>
-- Updated            - v0.2 - MariaDB support: flavor/version detection, per-flavor rules,
--                             Lua 5.1 and 5.3+ compatible rulebase loading

author = "Patrik Karlsson"
license = "Same as Nmap--See http://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

local nmap = require 'nmap'
local stdnse = require 'stdnse'
local shortport = require 'shortport'
local mysql = require 'mysql'

portrule = shortport.port_or_service({3306, 3307}, {"mysql", "mariadb"})

local function loadAuditRulebase(filename, ctx)
	local rules = {}
	local env = setmetatable({
		test = function(t) table.insert(rules, t) end;
		ctx = ctx;
		FLAVOR = ctx.flavor;
		IS_MARIADB = ctx.flavor == "mariadb";
		IS_MYSQL = ctx.flavor ~= "mariadb";
		VERSION = ctx.version_string;
	}, {__index = _G})

	local chunk, err
	if setfenv then
		chunk, err = loadfile(filename)
		if chunk then setfenv(chunk, env) end
	else
		chunk, err = loadfile(filename, "t", env)
	end
	if not chunk then
		return false, ("ERROR: Failed to load rulebase:\n%s"):format(err)
	end

	local ok, perr = pcall(chunk)
	if not ok then
		return false, ("ERROR: Failed to run rulebase:\n%s"):format(perr)
	end
	return true, rules, rawget(env, "TEMPLATE_NAME")
end

-- Parse "5.5.5-10.6.12-MariaDB-log" / "8.0.33-0ubuntu1" into numbers.
local function parseVersion(str)
	str = str or ""
	-- MariaDB prefixes the version with "5.5.5-" in the handshake for replication compat.
	local v = str:match("^5%.5%.5%-(%d+%.%d+%.%d+)") or str:match("(%d+%.%d+%.%d+)") or ""
	local a, b, c = v:match("^(%d+)%.(%d+)%.(%d+)")
	return { tonumber(a) or 0, tonumber(b) or 0, tonumber(c) or 0 }
end

local function versionGE(v, a, b, c)
	b, c = b or 0, c or 0
	if v[1] ~= a then return v[1] > a end
	if v[2] ~= b then return v[2] > b end
	return v[3] >= c
end

local function firstValue(res)
	local rows = res and (res.rows or res)
	return rows and rows[1] and rows[1][1], rows and rows[1] and rows[1][2]
end

local function buildContext(socket, greeting_version)
	local ctx = { version_string = greeting_version or "unknown", flavor = "mysql" }
	local forced = stdnse.get_script_args("mysql-audit.flavor")
	local status, res = mysql.sqlQuery(socket, "SELECT @@version, @@version_comment")
	local ver, comment
	if status then
		ver, comment = firstValue(res)
	end
	ver = ver or greeting_version or ""
	comment = comment or ""
	ctx.version_string = ver
	ctx.version_comment = comment
	ctx.version = parseVersion(ver)
	local mariadb = (greeting_version or ""):lower():find("mariadb", 1, true)
		or ver:lower():find("mariadb", 1, true)
		or comment:lower():find("mariadb", 1, true)
	if forced then
		ctx.flavor = forced:lower()
	elseif mariadb then
		ctx.flavor = "mariadb"
	end
	ctx.ge = function(a, b, c) return versionGE(ctx.version, a, b, c) end
	return ctx
end

action = function( host, port )

	local username = stdnse.get_script_args("mysql-audit.username")
	local password = stdnse.get_script_args("mysql-audit.password")
	local filename = stdnse.get_script_args("mysql-audit.filename")
		or nmap.fetchfile("nselib/data/mysql-cis.audit")
		or nmap.fetchfile("mysql-cis.audit")

	if ( not(filename) ) then
		return "\n  No audit rulebase file was supplied (see mysql-audit.filename)"
	end

	if ( not(username) ) then
		return "\n  No username was supplied (see mysql-audit.username)"
	end

	local socket = nmap.new_socket()
	local status, err = socket:connect(host, port)
	if ( not(status) ) then return ("ERROR: Failed to connect: %s"):format(tostring(err)) end

	local response
	status, response = mysql.receiveGreeting( socket )
	if ( not(status) ) then socket:close() return response end
	local greeting_version = response.version

	status, response = mysql.loginRequest( socket, { authversion = "post41", charset = response.charset }, username, password or "", response.salt )
	if ( not(status) ) then socket:close() return "ERROR: Failed to authenticate" end

	local ctx = buildContext(socket, greeting_version)

	local tests, template
	status, tests, template = loadAuditRulebase( filename, ctx )
	if ( not(status) ) then socket:close() return tests end

	local results = {}

	for _, test in ipairs(tests) do
		local skip = false
		if test.flavor then
			local flavors = ( "string" == type(test.flavor) ) and { test.flavor } or test.flavor
			skip = true
			for _, f in ipairs(flavors) do
				if f == ctx.flavor then skip = false end
			end
		end

		if not skip then
			-- sql may be a string, a list of strings, or a function(ctx) returning either
			local sql = test.sql
			if ( "function" == type(sql) ) then sql = sql(ctx) end
			local queries = ( "string" == type(sql) ) and { sql } or ( sql or {} )
			local rowstab = {}
			local failed = false

			for _, query in ipairs(queries) do
				local qstatus, row = mysql.sqlQuery( socket, query )
				if ( not(qstatus) ) then
					failed = true
					table.insert( results, ("%s: Failed to execute SQL statement"):format(test.id) )
					break
				else
					table.insert(rowstab, row)
				end
			end

			if ( not(failed) and #rowstab > 0 ) then
				local result_part = {}
				local ok, res = pcall(test.check, rowstab, ctx)
				if ( not(ok) ) then
					table.insert( results, ("%s: Check failed to run: %s"):format(test.id, tostring(res)) )
				else
					local st = ( res.review and "REVIEW" ) or (res.status and "SUCCESS" or "FAIL")
					table.insert( result_part, ("%s: %s => %s"):format(test.id, test.desc, st) )
					if ( res.result ) then
						table.insert(result_part, { res.result })
					end
					table.insert( results, result_part )
				end
			end
		end
	end

	socket:close()
	results.name = ("%s [%s %s]"):format(template or "MySQL/MariaDB audit", ctx.flavor == "mariadb" and "MariaDB" or "MySQL", ctx.version_string)

	table.insert(results, {"", ("The audit was performed using the db-account: %s"):format(username)})

	return stdnse.format_output(true, { results })
end
