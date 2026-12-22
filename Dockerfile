# The whole lab in one container, for macOS, Windows or any machine where you do not want to use sudo.
#   docker build -t vajra-sentinel .
#   docker run --rm -it --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined vajra-sentinel
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables util-linux libgomp1 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/vajra
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PATH="/opt/vajra:$PATH"
CMD ["sh", "-c", "vajra up && exec bash"]
