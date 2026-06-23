from pydub import AudioSegment
import os

# Force pydub to use your ffmpeg.exe
AudioSegment.converter = r"C:\Users\umava\Downloads\ffmpeg-8.0-essentials_build\ffmpeg-8.0-essentials_build\bin\ffmpeg.exe"

# Optional: also set ffprobe if needed
AudioSegment.ffprobe = r"C:\Users\umava\Downloads\ffmpeg-8.0-essentials_build\ffmpeg-8.0-essentials_build\bin\ffprobe.exe"

import wave
from utils import message_to_bin, bin_to_message, TERMINATOR, check_file_exists, generate_default_output_name
from encryption_handler import encrypt_message, decrypt_message
import random

def encode_audio(audio_path, message, password, output_path=None):
    if not check_file_exists(audio_path):
        return False

    encrypted_msg = encrypt_message(message, password)
    if not encrypted_msg:
        return False

    payload_bin = message_to_bin(encrypted_msg + TERMINATOR)
    audio = wave.open(audio_path, 'rb')
    frames = list(audio.readframes(audio.getnframes()))

    if len(payload_bin) > len(frames):
        print("❌ Audio too short")
        audio.close()
        return False

    if not output_path:
        output_path = generate_default_output_name(audio_path)

    random.seed(password)
    indices = list(range(len(frames)))
    random.shuffle(indices)

    for idx, bit in zip(indices, payload_bin):
        if (frames[idx] & 1) != int(bit):
            frames[idx] ^= 1

    encoded = wave.open(output_path, 'wb')
    encoded.setparams(audio.getparams())
    encoded.writeframes(bytes(frames))
    audio.close()
    encoded.close()
    print(f"✅ Audio encoded: {output_path}")
    return True

def decode_audio(audio_path, password):
    if not check_file_exists(audio_path):
        return ""

    audio = wave.open(audio_path, 'rb')
    frames = list(audio.readframes(audio.getnframes()))
    audio.close()

    random.seed(password)
    indices = list(range(len(frames)))
    random.shuffle(indices)

    binary_data = "".join(str(frames[i] & 1) for i in indices)
    text = bin_to_message(binary_data)
    if TERMINATOR not in text:
        print("❌ No message found")
        return ""
    raw_msg = text.split(TERMINATOR)[0]
    return decrypt_message(raw_msg, password)