import cv2
import numpy as np
from utils import (
    message_to_bin,
    bin_to_message,
    TERMINATOR,
    check_file_exists,
    generate_default_output_name,
    shuffle_coords,
)
from encryption_handler import encrypt_message, decrypt_message

# MoviePy imports for version 2.x
from moviepy.video.io.VideoFileClip import VideoFileClip
from moviepy.audio.io.AudioFileClip import AudioFileClip


def encode_video(video_path, message, password, output_path=None):
    if not check_file_exists(video_path):
        return False

    encrypted_msg = encrypt_message(message, password)
    if not encrypted_msg:
        return False

    payload_bin = message_to_bin(encrypted_msg + TERMINATOR)

    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        print("❌ Could not open video")
        return False

    fourcc = cv2.VideoWriter_fourcc(*"mp4v")
    fps = cap.get(cv2.CAP_PROP_FPS)
    width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

    if not output_path:
        output_path = generate_default_output_name(video_path, suffix="_stego", default_ext=".mp4")

    out = cv2.VideoWriter(output_path, fourcc, fps, (width, height))

    total_pixels = width * height * int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    if len(payload_bin) > total_pixels * 3:
        print("❌ Video too small for message")
        cap.release()
        out.release()
        return False

    coords = shuffle_coords(width, height, password)
    bit_index = 0

    while True:
        ret, frame = cap.read()
        if not ret:
            break

        for x, y in coords:
            if bit_index >= len(payload_bin):
                break
            pixel = list(frame[y, x])
            for i in range(3):
                if bit_index < len(payload_bin):
                    pixel[i] = (pixel[i] & ~1) | int(payload_bin[bit_index])
                    bit_index += 1
            frame[y, x] = np.array(pixel, dtype=np.uint8)

        out.write(frame)
        if bit_index >= len(payload_bin):
            break

    cap.release()
    out.release()
    print(f"✅ Video encoded (without audio): {output_path}")

    # Re-add audio with MoviePy
    try:
        original_video = VideoFileClip(video_path)
        encoded_video = VideoFileClip(output_path)

        final = encoded_video.set_audio(original_video.audio)
        final.write_videofile(output_path, codec="libx264", audio_codec="aac")

        print("✅ Audio re-added to encoded video")
    except Exception as e:
        print(f"⚠️ Could not re-add audio: {e}")

    return True


def decode_video(video_path, password):
    if not check_file_exists(video_path):
        return ""

    cap = cv2.VideoCapture(video_path)
    width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

    coords = shuffle_coords(width, height, password)
    binary_data = ""

    while True:
        ret, frame = cap.read()
        if not ret:
            break

        for x, y in coords:
            pixel = frame[y, x]
            for val in pixel[:3]:
                binary_data += str(val & 1)
                text_so_far = bin_to_message(binary_data)
                if TERMINATOR in text_so_far:
                    binary_data = binary_data[: len(message_to_bin(text_so_far.split(TERMINATOR)[0] + TERMINATOR))]
                    break
            if TERMINATOR in bin_to_message(binary_data):
                break

        if TERMINATOR in bin_to_message(binary_data):
            break

    cap.release()
    raw_msg = bin_to_message(binary_data).replace(TERMINATOR, "")
    return decrypt_message(raw_msg, password)
