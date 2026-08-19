rule 'brute_force_login' do
  match path: '/login', status: [401, 403]
  window_seconds 60
  threshold 8
  severity 'high'
  description '8+ failed login attempts from the same IP within 60 seconds'
end
