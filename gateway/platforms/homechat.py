"""HomeChat gateway adapter.

Connects to a self-hosted HomeChat server via WebSocket for real-time
messaging. HomeChat uses E2E encryption (libsodium sealed box) and
challenge-response authentication (Ed25519).

Environment variables:
    HOMECHAT_SERVER_URL         Server URL (e.g. http://10.0.0.5:8000)
    HOMECHAT_KEY_FILE           Path to .key.json file
    HOMECHAT_ALLOWED_USERS      Comma-separated user IDs (optional)
    HOMECHAT_HOME_CHANNEL       Conversation ID for cron/notification delivery
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from gateway.config import Platform, PlatformConfig
from gateway.platforms.base import (
    BasePlatformAdapter,
    MessageEvent,
    MessageType,
    SendResult,
)

logger = logging.getLogger(__name__)

MAX_MESSAGE_LENGTH = 4000

# Reconnect parameters
_RECONNECT_BASE_DELAY = 2.0
_RECONNECT_MAX_DELAY = 60.0


def check_homechat_requirements() -> bool:
    """Return True if the HomeChat adapter can be used."""
    key_file = os.getenv("HOMECHAT_KEY_FILE", "")
    server_url = os.getenv("HOMECHAT_SERVER_URL", "")
    if not key_file:
        logger.debug("HomeChat: HOMECHAT_KEY_FILE not set")
        return False
    if not server_url:
        logger.debug("HomeChat: HOMECHAT_SERVER_URL not set")
        return False
    if not os.path.exists(key_file):
        logger.warning("HomeChat: key file %s not found", key_file)
        return False
    try:
        import nacl.public  # noqa: F401
        return True
    except ImportError:
        logger.warning("HomeChat: PyNaCl not installed (pip install PyNaCl)")
        return False


# ---------------------------------------------------------------------------
# Crypto helpers (libsodium-compatible sealed box)
# ---------------------------------------------------------------------------

def _b64decode(s: str) -> bytes:
    """Decode base64 tolerating missing padding and URL-safe variants."""
    s = s.replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s)


def _b64encode_urlsafe_nopad(data: bytes) -> str:
    """Encode as URL-safe base64 without padding (matches libsodium default)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sealed_box_decrypt(ciphertext_b64: str, public_key_hex: str, private_key_hex: str) -> str:
    import nacl.public
    import nacl.hash
    import nacl.encoding

    combined = _b64decode(ciphertext_b64)
    ephemeral_pk = combined[:32]
    box_ct = combined[32:]
    recipient_pk = bytes.fromhex(public_key_hex)
    recipient_sk = bytes.fromhex(private_key_hex)
    nonce = nacl.hash.blake2b(
        ephemeral_pk + recipient_pk,
        digest_size=24,
        encoder=nacl.encoding.RawEncoder,
    )
    box = nacl.public.Box(
        nacl.public.PrivateKey(recipient_sk),
        nacl.public.PublicKey(ephemeral_pk),
    )
    return box.decrypt(box_ct, nonce).decode("utf-8")


def _sealed_box_encrypt(plaintext: str, recipient_public_key_hex: str) -> str:
    import nacl.public
    import nacl.hash
    import nacl.encoding

    msg = plaintext.encode("utf-8")
    recipient_pk = bytes.fromhex(recipient_public_key_hex)
    ephemeral = nacl.public.PrivateKey.generate()
    ephemeral_pk = ephemeral.public_key.encode()
    nonce = nacl.hash.blake2b(
        ephemeral_pk + recipient_pk,
        digest_size=24,
        encoder=nacl.encoding.RawEncoder,
    )
    box = nacl.public.Box(ephemeral, nacl.public.PublicKey(recipient_pk))
    encrypted = box.encrypt(msg, nonce)
    combined = ephemeral_pk + encrypted.ciphertext
    return _b64encode_urlsafe_nopad(combined)


def _sealed_box_decrypt_bytes(ciphertext: bytes, public_key_hex: str, private_key_hex: str) -> bytes:
    """Decrypt binary sealed box (for media blobs)."""
    import nacl.public
    import nacl.hash
    import nacl.encoding

    ephemeral_pk = ciphertext[:32]
    box_ct = ciphertext[32:]
    recipient_pk = bytes.fromhex(public_key_hex)
    recipient_sk = bytes.fromhex(private_key_hex)
    nonce = nacl.hash.blake2b(
        ephemeral_pk + recipient_pk,
        digest_size=24,
        encoder=nacl.encoding.RawEncoder,
    )
    box = nacl.public.Box(
        nacl.public.PrivateKey(recipient_sk),
        nacl.public.PublicKey(ephemeral_pk),
    )
    return box.decrypt(box_ct, nonce)


def _sealed_box_encrypt_bytes(data: bytes, recipient_public_key_hex: str) -> bytes:
    """Encrypt binary data using sealed box (for media blobs)."""
    import nacl.public
    import nacl.hash
    import nacl.encoding

    recipient_pk = bytes.fromhex(recipient_public_key_hex)
    ephemeral = nacl.public.PrivateKey.generate()
    ephemeral_pk = ephemeral.public_key.encode()
    nonce = nacl.hash.blake2b(
        ephemeral_pk + recipient_pk,
        digest_size=24,
        encoder=nacl.encoding.RawEncoder,
    )
    box = nacl.public.Box(ephemeral, nacl.public.PublicKey(recipient_pk))
    encrypted = box.encrypt(data, nonce)
    return ephemeral_pk + encrypted.ciphertext


def _sign_message(message_hex: str, signing_private_key_hex: str) -> str:
    import nacl.signing
    msg = bytes.fromhex(message_hex)
    sk = nacl.signing.SigningKey(bytes.fromhex(signing_private_key_hex)[:32])
    signed = sk.sign(msg)
    return signed.signature.hex()


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------

class HomeChatAdapter(BasePlatformAdapter):
    """Gateway adapter for HomeChat (self-hosted E2E encrypted IM)."""

    def __init__(self, config: PlatformConfig):
        super().__init__(config, Platform.HOMECHAT)

        self._server_url: str = (
            config.extra.get("server_url", "")
            or os.getenv("HOMECHAT_SERVER_URL", "")
        ).rstrip("/")
        self._ws_url: str = self._server_url.replace("http://", "ws://").replace("https://", "wss://") + "/ws"

        key_file = config.extra.get("key_file", "") or os.getenv("HOMECHAT_KEY_FILE", "")
        with open(key_file) as f:
            kd = json.load(f)
        self._user_id: str = kd["userId"]
        self._username: str = kd.get("username", "Bot")
        self._public_key: str = kd["publicKey"]
        self._private_key: str = kd["privateKey"]
        self._signing_public_key: str = kd["signingPublicKey"]
        self._signing_private_key: str = kd["signingPrivateKey"]

        self._token: str = ""
        self._session: Any = None  # aiohttp.ClientSession
        self._ws: Any = None       # aiohttp.ClientWebSocketResponse
        self._ws_task: Optional[asyncio.Task] = None
        self._closing = False

        # Cache of user_id -> public_key
        self._pubkey_cache: Dict[str, str] = {}

    # ------------------------------------------------------------------
    # HTTP helpers (uses persistent aiohttp session)
    # ------------------------------------------------------------------

    async def _ensure_session(self) -> None:
        import aiohttp
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30)
            )

    async def _http_post(self, path: str, body: dict, auth: bool = False) -> dict:
        await self._ensure_session()
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self._token}"
        async with self._session.post(
            f"{self._server_url}{path}", json=body, headers=headers
        ) as resp:
            resp.raise_for_status()
            return await resp.json()

    async def _http_get(self, path: str) -> dict:
        await self._ensure_session()
        headers = {"Authorization": f"Bearer {self._token}"}
        async with self._session.get(
            f"{self._server_url}{path}", headers=headers
        ) as resp:
            resp.raise_for_status()
            return await resp.json()

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    async def _login(self) -> None:
        data = await self._http_post("/auth/login", {"user_id": self._user_id})
        nonce = data["nonce"]
        signature = _sign_message(nonce, self._signing_private_key)
        data = await self._http_post("/auth/login/verify", {
            "user_id": self._user_id,
            "nonce": nonce,
            "signature": signature,
        })
        self._token = data["session_token"]
        logger.info("[homechat] Logged in as %s (%s)", self._username, self._user_id)

    async def _get_pubkey(self, user_id: str) -> str:
        if user_id in self._pubkey_cache:
            return self._pubkey_cache[user_id]
        data = await self._http_get(f"/users/{user_id}/pubkey")
        self._pubkey_cache[user_id] = data["public_key"]
        return data["public_key"]

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    async def connect(self) -> bool:
        try:
            await self._login()
        except Exception as e:
            logger.error("[homechat] Login failed: %s", e)
            self._set_fatal_error("login_failed", str(e), retryable=True)
            return False

        self._closing = False
        self._ws_task = asyncio.create_task(self._ws_loop())
        self._mark_connected()
        return True

    async def disconnect(self) -> None:
        self._closing = True

        if self._ws_task and not self._ws_task.done():
            self._ws_task.cancel()
            try:
                await self._ws_task
            except (asyncio.CancelledError, Exception):
                pass

        if self._ws and not self._ws.closed:
            await self._ws.close()
            self._ws = None

        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

        self._mark_disconnected()

    async def _ws_loop(self) -> None:
        """Connect to WebSocket and listen, reconnecting on failure."""
        delay = _RECONNECT_BASE_DELAY
        while not self._closing:
            try:
                await self._ws_connect_and_listen()
                delay = _RECONNECT_BASE_DELAY
            except asyncio.CancelledError:
                return
            except Exception as e:
                if self._closing:
                    return
                logger.warning("[homechat] WebSocket error: %s — reconnecting in %.0fs", e, delay)

            if self._closing:
                return

            await asyncio.sleep(delay)
            delay = min(delay * 2, _RECONNECT_MAX_DELAY)
            # Re-login before reconnecting (token may have expired)
            try:
                await self._login()
            except Exception as e:
                logger.error("[homechat] Re-login failed: %s", e)

    async def _ws_connect_and_listen(self) -> None:
        """Single WebSocket session: connect, authenticate, process messages."""
        import aiohttp

        await self._ensure_session()
        self._ws = await self._session.ws_connect(self._ws_url, heartbeat=30.0)

        # Authenticate: send token as first message
        await self._ws.send_json({"type": "auth", "token": self._token})
        logger.info("[homechat] WebSocket connected")

        async for raw_msg in self._ws:
            if self._closing:
                return

            if raw_msg.type == aiohttp.WSMsgType.TEXT:
                try:
                    data = json.loads(raw_msg.data)
                    if data.get("type") == "message":
                        await self._on_message(data)
                except json.JSONDecodeError:
                    pass
            elif raw_msg.type in (
                aiohttp.WSMsgType.ERROR,
                aiohttp.WSMsgType.CLOSE,
                aiohttp.WSMsgType.CLOSING,
                aiohttp.WSMsgType.CLOSED,
            ):
                logger.info("[homechat] WebSocket closed (%s)", raw_msg.type)
                break

    # ------------------------------------------------------------------
    # Inbound messages
    # ------------------------------------------------------------------

    async def _download_and_decrypt_media(self, blob_id: str, mime: str, filename: str) -> Optional[str]:
        """Download an encrypted media blob, decrypt it, save to temp file. Returns path."""
        try:
            await self._ensure_session()
            headers = {"Authorization": f"Bearer {self._token}"}
            async with self._session.get(
                f"{self._server_url}/media/{blob_id}", headers=headers
            ) as resp:
                resp.raise_for_status()
                encrypted = await resp.read()

            decrypted = _sealed_box_decrypt_bytes(encrypted, self._public_key, self._private_key)

            ext = Path(filename).suffix if filename else ""
            if not ext and mime:
                # Guess extension from MIME
                ext_map = {
                    "image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif",
                    "image/webp": ".webp", "video/mp4": ".mp4", "audio/ogg": ".ogg",
                    "application/pdf": ".pdf", "text/plain": ".txt",
                }
                ext = ext_map.get(mime, "")

            fd, path = tempfile.mkstemp(suffix=ext, prefix="homechat_")
            with os.fdopen(fd, "wb") as f:
                f.write(decrypted)

            logger.info("[homechat] Downloaded media %s -> %s (%d bytes)", blob_id[:8], path, len(decrypted))
            return path
        except Exception as e:
            logger.error("[homechat] Failed to download media %s: %s", blob_id, e)
            return None

    def _mime_to_message_type(self, mime: str) -> MessageType:
        if mime.startswith("image/"):
            return MessageType.PHOTO
        elif mime.startswith("video/"):
            return MessageType.VIDEO
        elif mime.startswith("audio/"):
            return MessageType.AUDIO
        return MessageType.DOCUMENT

    async def _on_message(self, data: dict) -> None:
        sender_id = data.get("from", "")
        conv_id = data.get("to", "")
        ciphertext = data.get("ciphertext", "")

        if not sender_id or not conv_id or not ciphertext:
            return
        if sender_id == self._user_id:
            return

        try:
            plaintext = _sealed_box_decrypt(ciphertext, self._public_key, self._private_key)
            payload = json.loads(plaintext)
            text = payload.get("text", "")
            media = payload.get("media")
        except Exception as e:
            logger.warning("[homechat] Decrypt failed from %s: %s", sender_id, e)
            return

        # Handle media attachments
        media_urls = []
        media_types = []
        msg_type = MessageType.TEXT

        if media and media.get("blob_id"):
            mime = media.get("mime", "application/octet-stream")
            filename = media.get("filename", "")
            path = await self._download_and_decrypt_media(media["blob_id"], mime, filename)
            if path:
                media_urls.append(path)
                media_types.append(mime)
                msg_type = self._mime_to_message_type(mime)
                if not text:
                    text = f"[File: {filename}]" if filename else "[File attachment]"

        if not text and not media_urls:
            return

        logger.info("[homechat] Message from %s in %s: %s", sender_id, conv_id[:8], text[:80])

        source = self.build_source(
            chat_id=conv_id,
            user_id=sender_id,
            chat_type="dm",
        )

        event = MessageEvent(
            text=text,
            message_type=msg_type,
            source=source,
            message_id=data.get("id"),
            media_urls=media_urls,
            media_types=media_types,
            auto_skill="homechat",
        )
        await self.handle_message(event)

    # ------------------------------------------------------------------
    # Outbound messages
    # ------------------------------------------------------------------

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SendResult:
        """Send an encrypted message to a HomeChat conversation."""
        if not self._ws or self._ws.closed or not self._token:
            return SendResult(success=False, error="Not connected")

        try:
            # For DM: get the other member's public key to encrypt
            members = await self._http_get(f"/conversations/{chat_id}/members")
            other = next((m for m in members if m["user_id"] != self._user_id), None)
            if not other:
                return SendResult(success=False, error="No recipient found")

            recipient_pubkey = await self._get_pubkey(other["user_id"])

            # Chunk long messages
            chunks = [content[i:i + MAX_MESSAGE_LENGTH] for i in range(0, len(content), MAX_MESSAGE_LENGTH)]

            import secrets
            last_msg_id = None
            for chunk in chunks:
                payload = json.dumps({"text": chunk})
                ciphertext = _sealed_box_encrypt(payload, recipient_pubkey)
                msg_id = secrets.token_hex(16)
                msg = {
                    "type": "message",
                    "id": msg_id,
                    "to": chat_id,
                    "content_type": "markdown",
                    "ciphertext": ciphertext,
                    "timestamp": int(asyncio.get_event_loop().time()),
                }
                await self._ws.send_json(msg)
                last_msg_id = msg_id

            return SendResult(success=True, message_id=last_msg_id)
        except Exception as e:
            logger.error("[homechat] Send failed: %s", e)
            return SendResult(success=False, error=str(e))

    async def send_typing(self, chat_id: str, **kwargs) -> None:
        """Send typing indicator."""
        if self._ws and not self._ws.closed:
            try:
                await self._ws.send_json({"type": "typing", "to": chat_id})
            except Exception:
                pass

    async def send_status(self, chat_id: str, level: str, text: str) -> None:
        """Send a transient status event (shown as banner, not stored in history)."""
        if self._ws and not self._ws.closed:
            try:
                await self._ws.send_json({
                    "type": "status",
                    "to": chat_id,
                    "level": level,
                    "text": text,
                })
            except Exception:
                pass

    async def _notify_user_error(self, chat_id: str, error: Exception, metadata=None) -> None:
        """Send errors as status banners instead of chat messages."""
        error_type = type(error).__name__
        error_detail = str(error)[:300] if str(error) else "no details available"
        text = f"{error_type}: {error_detail}"
        await self.send_status(chat_id, "error", text)

    async def _upload_encrypted_media(
        self, chat_id: str, file_path: str, mime: str, filename: str, caption: Optional[str] = None,
    ) -> SendResult:
        """Read a local file, encrypt with sealed box, upload, send as media message."""
        if not self._ws or self._ws.closed or not self._token:
            return SendResult(success=False, error="Not connected")

        try:
            data = Path(file_path).read_bytes()
            file_size = len(data)

            # Get recipient pubkey
            members = await self._http_get(f"/conversations/{chat_id}/members")
            other = next((m for m in members if m["user_id"] != self._user_id), None)
            if not other:
                return SendResult(success=False, error="No recipient found")
            recipient_pubkey = await self._get_pubkey(other["user_id"])

            # Encrypt file bytes with sealed box
            encrypted = _sealed_box_encrypt_bytes(data, recipient_pubkey)

            # Upload encrypted blob
            await self._ensure_session()
            import aiohttp
            form = aiohttp.FormData()
            form.add_field("file", encrypted, filename="blob", content_type="application/octet-stream")
            async with self._session.post(
                f"{self._server_url}/media/upload",
                data=form,
                headers={"Authorization": f"Bearer {self._token}"},
            ) as resp:
                resp.raise_for_status()
                upload_result = await resp.json()
            blob_id = upload_result["blob_id"]

            # Send media message via WS
            payload_obj = {
                "text": caption or "",
                "media": {"filename": filename, "mime": mime, "size": file_size, "blob_id": blob_id},
            }
            payload = json.dumps(payload_obj)
            ciphertext = _sealed_box_encrypt(payload, recipient_pubkey)

            import secrets
            msg_id = secrets.token_hex(16)
            msg = {
                "type": "message",
                "id": msg_id,
                "to": chat_id,
                "content_type": "media",
                "ciphertext": ciphertext,
                "media_ref": blob_id,
                "timestamp": int(asyncio.get_event_loop().time()),
            }
            await self._ws.send_json(msg)

            logger.info("[homechat] Sent media %s (%s, %d bytes) to %s", filename, mime, file_size, chat_id[:8])
            return SendResult(success=True, message_id=msg_id)
        except Exception as e:
            logger.error("[homechat] Send media failed: %s", e)
            return SendResult(success=False, error=str(e))

    async def send_image(
        self,
        chat_id: str,
        image_url: str,
        caption: Optional[str] = None,
        **kwargs,
    ) -> SendResult:
        text = caption or "[Image]"
        return await self.send(chat_id, text)

    async def send_image_file(
        self,
        chat_id: str,
        image_path: str,
        caption: Optional[str] = None,
        **kwargs,
    ) -> SendResult:
        filename = Path(image_path).name
        # Guess MIME from extension
        ext = Path(image_path).suffix.lower()
        mime_map = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
                    ".gif": "image/gif", ".webp": "image/webp"}
        mime = mime_map.get(ext, "image/jpeg")
        return await self._upload_encrypted_media(chat_id, image_path, mime, filename, caption)

    async def send_document(
        self,
        chat_id: str,
        file_path: str,
        caption: Optional[str] = None,
        file_name: Optional[str] = None,
        **kwargs,
    ) -> SendResult:
        filename = file_name or Path(file_path).name
        ext = Path(file_path).suffix.lower()
        mime_map = {
            ".pdf": "application/pdf", ".txt": "text/plain", ".json": "application/json",
            ".csv": "text/csv", ".zip": "application/zip", ".mp4": "video/mp4",
            ".mp3": "audio/mpeg", ".ogg": "audio/ogg",
        }
        mime = mime_map.get(ext, "application/octet-stream")
        return await self._upload_encrypted_media(chat_id, file_path, mime, filename, caption)

    @staticmethod
    def extract_local_files(content: str) -> tuple:
        """Detect local file paths in response text — extends base to include documents."""
        import re

        _ALL_EXTS = (
            '.png', '.jpg', '.jpeg', '.gif', '.webp',
            '.mp4', '.mov', '.avi', '.mkv', '.webm',
            '.pdf', '.txt', '.json', '.csv', '.zip', '.tar', '.gz',
            '.py', '.js', '.html', '.css', '.md', '.org',
            '.ogg', '.opus', '.mp3', '.wav', '.m4a',
            '.doc', '.docx', '.xls', '.xlsx', '.pptx',
        )
        ext_part = '|'.join(e.lstrip('.') for e in _ALL_EXTS)

        path_re = re.compile(
            r'(?<![/:\w.])(?:~/|/)(?:[\w.\-]+/)*[\w.\-]+\.(?:' + ext_part + r')\b',
            re.IGNORECASE,
        )

        # Skip paths inside code blocks
        code_spans: list = []
        for m in re.finditer(r'```[^\n]*\n.*?```', content, re.DOTALL):
            code_spans.append((m.start(), m.end()))
        for m in re.finditer(r'`[^`\n]+`', content):
            code_spans.append((m.start(), m.end()))

        def _in_code(pos: int) -> bool:
            return any(s <= pos < e for s, e in code_spans)

        found: list = []
        for match in path_re.finditer(content):
            if _in_code(match.start()):
                continue
            raw = match.group(0)
            expanded = os.path.expanduser(raw)
            if os.path.isfile(expanded):
                found.append((raw, expanded))

        seen: set = set()
        unique: list = []
        for raw, expanded in found:
            if expanded not in seen:
                seen.add(expanded)
                unique.append((raw, expanded))

        paths = [expanded for _, expanded in unique]
        cleaned = content
        for raw, _ in unique:
            cleaned = cleaned.replace(raw, '')
        cleaned = re.sub(r'\n{3,}', '\n\n', cleaned).strip()

        return paths, cleaned

    async def get_chat_info(self, chat_id: str) -> dict:
        return {"name": chat_id[:8], "type": "dm", "chat_id": chat_id}
