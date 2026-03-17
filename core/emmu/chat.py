import time
from typing import Dict, List, Optional
from core.core.database import ChatMessage, SessionLocal, init_db

class ChatManager:
    def __init__(self):
        init_db()

    def add_message(self, role: str, text: str, files: List[Dict] = None):
        session = SessionLocal()
        try:
            msg = ChatMessage(
                role=role,
                text=text,
                files=files or [],
                timestamp=time.time()
            )
            session.add(msg)
            session.commit()
            return {
                "id": msg.id,
                "role": msg.role,
                "text": msg.text,
                "files": msg.files,
                "timestamp": msg.timestamp
            }
        finally:
            session.close()

    def get_history(self, limit: int = 50) -> List[Dict]:
        session = SessionLocal()
        try:
            msgs = session.query(ChatMessage).order_by(ChatMessage.timestamp.asc()).suffix_with(f"LIMIT {limit}").all()
            # Note: suffix_with is a bit weird in some sqlalchemy versions, using limit() is safer
            msgs = session.query(ChatMessage).order_by(ChatMessage.timestamp.asc()).limit(limit).all()
            return [
                {
                    "id": m.id,
                    "role": m.role,
                    "text": m.text,
                    "files": m.files,
                    "timestamp": m.timestamp
                }
                for m in msgs
            ]
        finally:
            session.close()

    def clear_history(self):
        session = SessionLocal()
        try:
            session.query(ChatMessage).delete()
            session.commit()
        finally:
            session.close()

CHAT_MANAGER = ChatManager()
