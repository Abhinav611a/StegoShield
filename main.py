import argparse
from steganography_image import encode_image, decode_image
from steganography_audio import encode_audio, decode_audio
from steganography_video import encode_video, decode_video
from steganography_text import encode_text, decode_text
from steganography_network import send_covert_message, sniff_covert_message

def main():
    parser = argparse.ArgumentParser(description="Universal Steganography Tool")
    subparsers = parser.add_subparsers(dest="media", required=True, help="Media type")

    # ===== Image =====
    img_parser = subparsers.add_parser("image", help="Image steganography")
    img_parser.add_argument("mode", choices=["encode", "decode"], help="Encode or decode")
    img_parser.add_argument("--input", "-i", required=True, help="Input image path")
    img_parser.add_argument("--output", "-o", help="Output image path (for encoding)")
    img_parser.add_argument("--message", "-m", help="Message to hide (for encoding)")
    img_parser.add_argument("--password", "-p", required=True, help="Secret key/password")

    # ===== Audio =====
    aud_parser = subparsers.add_parser("audio", help="Audio steganography")
    aud_parser.add_argument("mode", choices=["encode", "decode"])
    aud_parser.add_argument("--input", "-i", required=True)
    aud_parser.add_argument("--output", "-o")
    aud_parser.add_argument("--message", "-m")
    aud_parser.add_argument("--password", "-p", required=True)

    # ===== Video =====
    vid_parser = subparsers.add_parser("video", help="Video steganography")
    vid_parser.add_argument("mode", choices=["encode", "decode"])
    vid_parser.add_argument("--input", "-i", required=True)
    vid_parser.add_argument("--output", "-o")
    vid_parser.add_argument("--message", "-m")
    vid_parser.add_argument("--password", "-p", required=True)

    # ===== Text =====
    txt_parser = subparsers.add_parser("text", help="Text steganography")
    txt_parser.add_argument("mode", choices=["encode", "decode"])
    txt_parser.add_argument("--input", "-i", required=True)
    txt_parser.add_argument("--output", "-o")
    txt_parser.add_argument("--message", "-m")
    txt_parser.add_argument("--password", "-p", required=True)

    # ===== Network =====
    net_parser = subparsers.add_parser("network", help="Network steganography")
    net_parser.add_argument("mode", choices=["encode", "decode"])
    net_parser.add_argument("--source", "-s", help="Source IP (for sending)")
    net_parser.add_argument("--destination", "-d", help="Destination IP (for sending)")
    net_parser.add_argument("--interface", "-f", help="Interface (for sniffing)")
    net_parser.add_argument("--sender", "-e", help="Sender IP (for sniffing)")
    net_parser.add_argument("--message", "-m", help="Message to send (for encoding)")
    net_parser.add_argument("--password", "-p", required=True)

    args = parser.parse_args()

    # ===== Execute based on media and mode =====
    if args.media == "image":
        if args.mode == "encode":
            if not args.message:
                print("❌ Message required for encoding")
                return
            encode_image(args.input, args.message, args.password, args.output)
        else:
            hidden = decode_image(args.input, args.password)
            if hidden:
                print("🔍 Hidden message:", hidden)

    elif args.media == "audio":
        if args.mode == "encode":
            if not args.message:
                print("❌ Message required for encoding")
                return
            encode_audio(args.input, args.message, args.password, args.output)
        else:
            hidden = decode_audio(args.input, args.password)
            if hidden:
                print("🔍 Hidden message:", hidden)

    elif args.media == "video":
        if args.mode == "encode":
            if not args.message:
                print("❌ Message required for encoding")
                return
            encode_video(args.input, args.message, args.password, args.output)
        else:
            hidden = decode_video(args.input, args.password)
            if hidden:
                print("🔍 Hidden message:", hidden)

    elif args.media == "text":
        if args.mode == "encode":
            if not args.message:
                print("❌ Message required for encoding")
                return
            with open(args.input, 'r', encoding='utf-8') as f:
                cover_text = f.read()
            encode_text(cover_text, args.message, args.password, args.output)
        else:
            hidden = decode_text(args.input, args.password)
            if hidden:
                print("🔍 Hidden message:", hidden)

    elif args.media == "network":
        if args.mode == "encode":
            if not all([args.source, args.destination, args.message]):
                print("❌ Source, destination, and message required")
                return
            send_covert_message(args.source, args.destination, args.message, args.password)
        else:
            if not all([args.interface, args.sender]):
                print("❌ Interface and sender required for sniffing")
                return
            hidden = sniff_covert_message(args.interface, args.sender, args.password)
            if hidden:
                print("🔍 Hidden message:", hidden)


if __name__ == "__main__":
    main()
