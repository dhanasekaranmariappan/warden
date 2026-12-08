-- Invented customer records for the Warden demo. No real people.
CREATE TABLE customers (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  region TEXT NOT NULL CHECK (region IN ('EU', 'APAC', 'NA')),
  segment TEXT NOT NULL
);
INSERT INTO customers (name, email, region, segment) VALUES
  ('Aino Virtanen',  'aino.virtanen@example.fi',  'EU',   'enterprise'),
  ('Lukas Becker',   'lukas.becker@example.de',   'EU',   'mid-market'),
  ('Sofia Rossi',    'sofia.rossi@example.it',    'EU',   'enterprise'),
  ('Priya Raman',    'priya.raman@example.in',    'APAC', 'enterprise'),
  ('Kenji Sato',     'kenji.sato@example.jp',     'APAC', 'mid-market'),
  ('Maya Thompson',  'maya.thompson@example.com', 'NA',   'enterprise'),
  ('Diego Alvarez',  'diego.alvarez@example.com', 'NA',   'small');
