#!/bin/bash

# Stop any existing container (if running)
docker stop angel-eye 2>/dev/null
docker rm angel-eye 2>/dev/null

echo -e "\033[0;36m🛡️ Deploying Angel Eye Scout in High-Security Sandbox...\033[0m"

# Run the container with maximum security settings
docker run -d --name angel-eye \
  -p 127.0.0.1:5959:5959 \
  --read-only \
  --tmpfs /tmp \
  --tmpfs /run \
  --tmpfs /var/log \
  --tmpfs /root \
  --cap-drop=ALL \
  --cap-add=SYS_ADMIN \
  --security-opt no-new-privileges \
  angel-eye-scout:v1

if [ $? -eq 0 ]; then
    echo -e "\033[0;32m✅ Fortress Active. Scout is listening on port 5959.\033[0m"
    echo -e "\033[0;37m📜 Tailing logs... (Press Ctrl+C to detach)\033[0m"
    docker logs -f angel-eye
else
    echo -e "\033[0;31m❌ Deployment Failed.\033[0m"
fi
