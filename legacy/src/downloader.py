import os
import json
import hashlib
from datetime import datetime
from loguru import logger
from .config import Config

class Downloader:
    def __init__(self, base_dir=Config.DOWNLOAD_DIR):
        self.base_dir = base_dir

    def calculate_sha256(self, content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()

    def get_target_dir(self, group_name: str, date_str: str) -> str:
        """
        Determines the directory path based on date.
        Expected date_str format: 'YYYY-MM-DD...'
        Result: base_dir/Group/Year/Month
        """
        try:
            # Flexible parsing: try to get YYYY and MM
            # If date_str is None or invalid, use 'Unknown'
            if not date_str:
                year, month = "Unknown", "Unknown"
            else:
                dt = datetime.fromisoformat(date_str.replace("Z", "+00:00").split(" ")[0]) # Basic ISO handling
                year = str(dt.year)
                month = f"{dt.month:02d}"
        except Exception:
            year, month = "Unknown", "Unknown"

        return os.path.join(self.base_dir, group_name, year, month)

    def detect_extension(self, content: bytes) -> str:
        """
        Detects file extension based on magic numbers.
        Returns the extension with dot (e.g., '.zip', '.exe').
        Defaults to '.bin' if unknown.
        """
        if content.startswith(b'PK\x03\x04'):
            return ".zip"
        if content.startswith(b'MZ'):
            return ".exe"
        if content.startswith(b'\x7fELF'):
            return ".elf"
        if content.startswith(b'%PDF'):
            return ".pdf"
        if content.startswith(b'\xd0\xcf\x11\xe0'):
            return ".doc" # Or .xls, .ppt (OLE)
        if content.startswith(b'\x25\x21\x50\x53'):
             return ".ps"
        if content.startswith(b'\x7b') and b'}' in content[:100]: # JSON likely { ... }
             return ".json"
        if content.startswith(b'Rar!\x1a\x07'):
            return ".rar"
        if content.startswith(b'\x1f\x8b'):
            return ".gz"
        if content.startswith(b'\x37\x7a\xbc\xaf\x27\x1c'):
            return ".7z"
        
        return ".bin"

    def save_file(self, content: bytes, metadata: dict, group_name: str) -> bool:
        file_hash = metadata.get("hash")
        if not file_hash:
            file_hash = self.calculate_sha256(content)

        # Determine path
        first_seen = metadata.get("first_seen")
        target_dir = self.get_target_dir(group_name, first_seen)
        
        os.makedirs(target_dir, exist_ok=True)
        original_name = metadata.get("filename")
        
        # Detect extension from content
        detected_ext = self.detect_extension(content)
        
        # Determine final filename
        if original_name and "unknown" not in original_name.lower():
            safe_name = os.path.basename(original_name)
            name_part, ext_part = os.path.splitext(safe_name)
            
            # If the original extension matches the detected type (or we detected .bin), respect original
            # But if we detected ZIP/EXE clearly and the original says otherwise, prefer detection or append?
            # User complaint: "zip exe mixed". 
            # If content is EXE but named .zip -> corrupted zip. 
            # If content is ZIP but named .exe -> SFX? 
            
            # Logic: 
            # 1. If detected is specific (ZIP, EXE, ELF, RAR, 7Z) and original ext is different -> warning/append
            # 2. If detected is .bin (unknown), trust original extension
            
            if detected_ext != ".bin":
                if ext_part.lower() != detected_ext:
                    # Mismatch. e.g. foo.bin but content is .zip -> foo.zip
                    # e.g. foo.zip but content is .exe -> foo.exe
                    # We should probably replace the extension to be safe and correct.
                    file_name = f"{name_part}{detected_ext}"
                else:
                    file_name = safe_name
            else:
                # Unknown content type, keep original name
                file_name = safe_name
        else:
            # No original name, use hash + detected extension
            file_name = f"{file_hash}{detected_ext}"
            
        file_path = os.path.join(target_dir, file_name)
        meta_path = os.path.join(target_dir, f"{file_hash}.json")

        if os.path.exists(file_path):
            logger.info(f"File already exists: {file_path}")
            return True

        try:
            with open(file_path, "wb") as f:
                f.write(content)
            
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(metadata, f, indent=4)
                
            logger.success(f"Saved {file_hash} to {target_dir}")
            return True
        except Exception as e:
            logger.error(f"Failed to save file: {e}")
            return False

    def exists(self, file_hash: str, group_name: str) -> bool:
        # This is a simple check. For absolute certainty we'd need a DB or efficient index.
        # But checking if the file exists in the filesystem requires knowing the date.
        # If we don't know the date, we can't easily check without walking directories.
        # For now, we rely on the download logic. If we download and it exists, we skip overwrite.
        # But to save bandwidth, StateManager usage is preferred.
        return False 
