import os
import random
import itertools

# Terminator for all steganography messages
TERMINATOR = "###END###"

def message_to_bin(message: str) -> str:
    """Convert a string to binary."""
    return ''.join(format(ord(c), '08b') for c in message)

def bin_to_message(binary: str) -> str:
    """Convert binary string back to text."""
    chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
    return ''.join(chr(int(c, 2)) for c in chars)

def check_file_exists(path: str) -> bool:
    if not os.path.exists(path):
        print(f"❌ File not found: {path}")
        return False
    return True

def add_extension_if_missing(path: str, default_ext=".bin") -> str:
    if not os.path.splitext(path)[1]:
        path += default_ext
    return path

def generate_default_output_name(input_path: str, suffix="_stego", default_ext=".bin") -> str:
    """
    Generate an output filename with proper extension depending on file type.
    Ensures OpenCV and other libraries can write the file safely.
    """
    base, ext = os.path.splitext(input_path)

    if not ext:
        ext = default_ext

    ext = ext.lower()

    # Define supported groups
    image_exts = [".png", ".jpg", ".jpeg", ".bmp", ".tiff"]
    audio_exts = [".wav", ".mp3", ".flac", ".ogg"]
    video_exts = [".mp4", ".avi", ".mov", ".mkv"]
    text_exts  = [".txt"]

    # Standardize output extensions
    if ext in image_exts:
        ext = ".png"   # safest for images
    elif ext in audio_exts:
        ext = ".wav"   # works best for wave LSB stego
    elif ext in video_exts:
        ext = ".mp4"   # standard video container
    elif ext in text_exts:
        ext = ".txt"
    else:
        ext = default_ext  # fallback for unknowns

    return f"{base}{suffix}{ext}"

def shuffle_coords(width: int, height: int, password: str):
    """Return a reproducible shuffled list of coordinates based on password."""
    random.seed(password)
    coords = list(itertools.product(range(width), range(height)))
    random.shuffle(coords)
    return coords

