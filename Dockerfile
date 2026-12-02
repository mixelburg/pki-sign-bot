FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends softhsm2 opensc openssl poppler-utils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY bot.py _stamp_preview.py ./

RUN useradd -m -u 10001 signer \
 && mkdir -p /app/state/incoming /app/state/signed /app/certs /var/lib/softhsm/tokens \
 && ln -s /app/state/incoming /app/incoming \
 && ln -s /app/state/signed /app/signed \
 && ln -s /app/state/audit.log /app/audit.log \
 && ln -s /app/state/offset.json /app/offset.json \
 && chown -R signer:signer /app /var/lib/softhsm

# SoftHSM config is fixed in the image so the token path does not depend on $HOME
RUN printf 'directories.tokendir = /var/lib/softhsm/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' \
    > /etc/softhsm2.conf \
 && chown signer:signer /etc/softhsm2.conf
ENV SOFTHSM2_CONF=/etc/softhsm2.conf

USER signer
CMD ["python", "bot.py"]
