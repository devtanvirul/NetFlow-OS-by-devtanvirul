-- Additive v5 extension; no customer, ledger or usage rewrite.
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS business_settings(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 brand_name TEXT NOT NULL CHECK(length(brand_name) BETWEEN 1 AND 80),
 accent TEXT NOT NULL CHECK(length(accent)=7 AND accent GLOB '#[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
 bkash_number TEXT NOT NULL CHECK(bkash_number='' OR (length(bkash_number)=11 AND bkash_number NOT GLOB '*[^0-9]*' AND substr(bkash_number,1,2)='01')),
 default_fee_minor INTEGER NOT NULL CHECK(typeof(default_fee_minor)='integer' AND default_fee_minor BETWEEN 0 AND 1000000000000)
);
INSERT OR IGNORE INTO business_settings VALUES(1,'NetFlow OS','#c2410c','',0);
COMMIT;
