from PIL import Image, ImageDraw, ImageFont

image_size = (60, 25)
background_color = "lightgoldenrodyellow"
text_color = "black"
text = "csv"
font_size = 16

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

img.save("save_csv.png")
print("Generated save_csv.png")