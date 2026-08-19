rule 'sql_injection_attempt' do
  query_contains "' OR '1'='1", 'UNION SELECT', "'--", 'DROP TABLE'
  severity 'critical'
  description 'Request query string contains a known SQL injection marker'
end
