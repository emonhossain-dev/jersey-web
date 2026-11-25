-- Jersey Auto website: PostgreSQL schema (generated from app/models.py).
-- The app creates these tables by itself on first start; use this file only to inspect or create them by hand:
--   psql -U jersey -d jersey -f schema.sql

CREATE TABLE audit_logs (
	id SERIAL NOT NULL, 
	actor_id INTEGER, 
	action VARCHAR(64) NOT NULL, 
	target_type VARCHAR(32) NOT NULL, 
	target_id VARCHAR(64) NOT NULL, 
	meta JSON NOT NULL, 
	ip VARCHAR(64) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_audit_logs_action ON audit_logs (action);
CREATE INDEX ix_audit_logs_created_at ON audit_logs (created_at);

CREATE TABLE packages (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	credits INTEGER NOT NULL, 
	price_bdt INTEGER NOT NULL, 
	devices INTEGER NOT NULL, 
	description TEXT NOT NULL, 
	is_active BOOLEAN NOT NULL, 
	sort_order INTEGER NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	deleted_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);


CREATE TABLE payment_methods (
	id SERIAL NOT NULL, 
	code VARCHAR(16) NOT NULL, 
	label VARCHAR(64) NOT NULL, 
	receiver_number VARCHAR(32) NOT NULL, 
	instructions TEXT NOT NULL, 
	is_active BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (code)
);


CREATE TABLE settings (
	key VARCHAR(64) NOT NULL, 
	value TEXT NOT NULL, 
	PRIMARY KEY (key)
);


CREATE TABLE users (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	email VARCHAR(255) NOT NULL, 
	phone VARCHAR(32) NOT NULL, 
	password_hash VARCHAR(255) NOT NULL, 
	role VARCHAR(16) NOT NULL, 
	is_active BOOLEAN NOT NULL, 
	email_verified_at TIMESTAMP WITH TIME ZONE, 
	token_version INTEGER NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	deleted_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_users_email ON users (email);

CREATE TABLE email_tokens (
	id SERIAL NOT NULL, 
	user_id INTEGER NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	used_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE UNIQUE INDEX ix_email_tokens_token_hash ON email_tokens (token_hash);
CREATE INDEX ix_email_tokens_user_id ON email_tokens (user_id);

CREATE TABLE payment_requests (
	id SERIAL NOT NULL, 
	user_id INTEGER NOT NULL, 
	package_id INTEGER, 
	package_name VARCHAR(120) NOT NULL, 
	credits INTEGER NOT NULL, 
	devices INTEGER NOT NULL, 
	amount_bdt INTEGER NOT NULL, 
	method_code VARCHAR(16) NOT NULL, 
	sender_number VARCHAR(32) NOT NULL, 
	trx_id VARCHAR(64) NOT NULL, 
	note VARCHAR(500) NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	admin_note VARCHAR(500) NOT NULL, 
	reviewed_by INTEGER, 
	reviewed_at TIMESTAMP WITH TIME ZONE, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_payment_method_trx UNIQUE (method_code, trx_id), 
	FOREIGN KEY(user_id) REFERENCES users (id), 
	FOREIGN KEY(package_id) REFERENCES packages (id), 
	FOREIGN KEY(reviewed_by) REFERENCES users (id)
);

CREATE INDEX ix_payment_requests_status ON payment_requests (status);
CREATE INDEX ix_payment_requests_user_id ON payment_requests (user_id);

CREATE TABLE licenses (
	id SERIAL NOT NULL, 
	key VARCHAR(32) NOT NULL, 
	user_id INTEGER, 
	package_id INTEGER, 
	payment_request_id INTEGER, 
	credits INTEGER NOT NULL, 
	credits_total INTEGER NOT NULL, 
	used INTEGER NOT NULL, 
	devices INTEGER NOT NULL, 
	disabled BOOLEAN NOT NULL, 
	note VARCHAR(255) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id), 
	FOREIGN KEY(package_id) REFERENCES packages (id), 
	UNIQUE (payment_request_id), 
	FOREIGN KEY(payment_request_id) REFERENCES payment_requests (id)
);

CREATE UNIQUE INDEX ix_licenses_key ON licenses (key);
CREATE INDEX ix_licenses_user_id ON licenses (user_id);

CREATE TABLE license_devices (
	id SERIAL NOT NULL, 
	license_id INTEGER NOT NULL, 
	machine VARCHAR(64) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_license_machine UNIQUE (license_id, machine), 
	FOREIGN KEY(license_id) REFERENCES licenses (id)
);

CREATE INDEX ix_license_devices_license_id ON license_devices (license_id);

