from PIL import Image, ImageDraw, ImageFont

image_size = (60, 25)  # Create a slightly larger image for better text rendering, then resize
background_color = "lightgreen"
text_color = "black"
text = "pcap"
font_size = 16  # Adjust as needed

try:
    font = ImageFont.truetype("arial.ttf", font_size)
except IOError:
    font = ImageFont.load_default()

img = Image.new("RGB", image_size, background_color)
draw = ImageDraw.Draw(img)
text_width, text_height = draw.textbbox((0, 0), text, font=font)[2:]
text_x = (image_size[0] - text_width) // 2
text_y = (image_size[1] - text_height) // 2

draw.text((text_x, text_y), text, fill=text_color, font=font)
img.save("save_pcap.png")

print("Generated save_pcap.png")