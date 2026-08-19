rule 'path_scanning' do
  match status: [404]
  window_seconds 30
  threshold 10
  severity 'medium'
  description '10+ distinct 404 responses to the same IP within 30 seconds (possible directory scanning)'
end
