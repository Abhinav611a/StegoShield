import cv2
import numpy as np
import random
from utils import message_to_bin, bin_to_message, TERMINATOR, check_file_exists, generate_default_output_name
from encryption_handler import encrypt_message, decrypt_message


def encode_image(image_path, message, password, output_path=None):
    if not check_file_exists(image_path):
        return False

    encrypted_msg = encrypt_message(message, password)
    if not encrypted_msg:
        return False

    payload_bin = message_to_bin(encrypted_msg + TERMINATOR)
    img = cv2.imread(image_path)
    if img is None:
        print("❌ Could not open image")
        return False

    flat = img.flatten()
    if len(payload_bin) > len(flat):
        print("❌ Image too small to hold message")
        return False

    if not output_path:
        # Always default to .png if no extension
        output_path = generate_default_output_name(image_path, suffix="_stego", default_ext=".png")
    else:
        # If user forgot extension → add .png
        if not any(output_path.lower().endswith(ext) for ext in [".png", ".jpg", ".jpeg", ".bmp", ".tiff"]):
            output_path += ".png"

    random.seed(password)
    indices = list(range(len(flat)))
    random.shuffle(indices)

    for idx, bit in zip(indices, payload_bin):
        if (flat[idx] & 1) != int(bit):
            flat[idx] ^= 1

    stego = flat.reshape(img.shape)
    cv2.imwrite(output_path, stego)
    print(f"✅ Image encoded: {output_path}")
    return True


def decode_image(image_path, password):
    if not check_file_exists(image_path):
        return ""

    img = cv2.imread(image_path)
    if img is None:
        print("❌ Could not open image")
        return ""

    flat = img.flatten()

    random.seed(password)
    indices = list(range(len(flat)))
    random.shuffle(indices)

    binary_data = "".join(str(flat[i] & 1) for i in indices)
    text = bin_to_message(binary_data)

    if TERMINATOR not in text:
        print("❌ No hidden message found")
        return ""

    raw_msg = text.split(TERMINATOR)[0]
    return decrypt_message(raw_msg, password)
