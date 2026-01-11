# Stop any existing container (if running)
docker stop angel-eye 2>$null
docker rm angel-eye 2>$null

Write-Host "🛡️ Deploying Angel Eye Scout in High-Security Sandbox..." -ForegroundColor Cyan

# Run the container with maximum security settings
docker run -d --name angel-eye `
  -p 127.0.0.1:5959:5959 `
  --read-only `
  --tmpfs /tmp `
  --tmpfs /run `
  --tmpfs /var/log `
  --tmpfs /root `
  --cap-drop=ALL `
  --cap-add=SYS_ADMIN `
  --security-opt no-new-privileges `
  angel-eye-scout:v1

if ($?) {
    Write-Host "✅ Fortress Active. Scout is listening on port 5959." -ForegroundColor Green
    Write-Host "📜 Tailing logs... (Press Ctrl+C to detach)" -ForegroundColor Gray
    docker logs -f angel-eye
} else {
    Write-Host "❌ Deployment Failed." -ForegroundColor Red
}
