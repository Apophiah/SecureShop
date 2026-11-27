-- SR-20: least-privilege database user (for a PostgreSQL deployment).
--
-- SQLite (used for the demo) has no database users: access is controlled by
-- file permissions instead. The setup makes the database file readable and
-- writable only by the account that runs the app (chmod 600), and schema
-- changes happen only in the setup script, not while the shop is running.
--
-- If the shop is moved to PostgreSQL, run the schema as an owner/admin role,
-- then give the application its own role that can only read and write rows.
-- It cannot DROP or ALTER tables, create new tables, or change the audit log.

CREATE ROLE secureshop_app LOGIN PASSWORD 'set-a-long-random-password-here';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO secureshop_app;

-- Normal shop data: read and write rows only.
GRANT SELECT, INSERT, UPDATE ON users, products, orders, order_items, password_resets TO secureshop_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON app_sessions TO secureshop_app;

-- Audit log: append and read only, never UPDATE or DELETE.
GRANT SELECT, INSERT ON audit_log TO secureshop_app;

-- Sequences used for ids.
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO secureshop_app;

-- Deliberately NOT granted: CREATE, DROP, ALTER, TRUNCATE, superuser.
