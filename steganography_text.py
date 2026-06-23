from utils import message_to_bin, bin_to_message, TERMINATOR, check_file_exists, generate_default_output_name
from encryption_handler import encrypt_message, decrypt_message

# -------------------------------
# Encode Text
# -------------------------------
def encode_text(cover_text, message, password, output_path=None):
    encrypted_msg = encrypt_message(message, password)
    if not encrypted_msg:
        return False

    payload_bin = message_to_bin(encrypted_msg + TERMINATOR)

    encoded_text = ""
    bit_index = 0

    for char in cover_text:
        encoded_text += char
        if bit_index < len(payload_bin):
            encoded_text += '\u200b' if payload_bin[bit_index] == '0' else '\u200c'
            bit_index += 1

    while bit_index < len(payload_bin):
        encoded_text += '\u200b' if payload_bin[bit_index] == '0' else '\u200c'
        bit_index += 1

    if not output_path:
        output_path = generate_default_output_name("text_file.txt", default_ext=".txt")

    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(encoded_text)
        print(f"✅ Text encoded: {output_path}")
        return True
    except Exception as e:
        print(f"❌ Error during encoding: {e}")
        return False


# -------------------------------
# Decode Text
# -------------------------------
def decode_text(encoded_text_path, password):
    if not check_file_exists(encoded_text_path):
        return ""

    try:
        with open(encoded_text_path, 'r', encoding='utf-8') as f:
            content = f.read()

        binary_data = ""
        for char in content:
            if char == '\u200b':
                binary_data += '0'
            elif char == '\u200c':
                binary_data += '1'

        if TERMINATOR not in bin_to_message(binary_data):
            print("❌ No message found")
            return ""

        raw_msg = bin_to_message(binary_data).split(TERMINATOR)[0]
        return decrypt_message(raw_msg, password)
    except Exception as e:
        print(f"❌ Error during decoding: {e}")
        return ""


# -------------------------------
# GUI Button Helper
# -------------------------------
def decode_text_button_clicked(self):
    text_path = self.text_input.text()
    key = self.text_key_input.text()
    try:
        hidden_msg = decode_text(text_path, key)
        decrypted_msg = decrypt_message(hidden_msg, key) if hidden_msg else None
        self.text_output.setText(decrypted_msg or hidden_msg or "❌ No hidden message found.")
    except Exception as e:
        self.text_output.setText(f"❌ Error decoding text: {e}")