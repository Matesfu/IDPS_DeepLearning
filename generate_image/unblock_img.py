from PIL import Image, ImageDraw

image_size = (30, 30)
background_color = "lightcoral"
line_color = "black"
circle_color = "white"
line_width = 3

img = Image.new("RGB", image_size, background_color)
draw = ImageDraw.Draw(img)

# Draw a circle
center_x = image_size[0] // 2
center_y = image_size[1] // 2
radius = min(center_x, center_y) - 5
draw.ellipse((center_x - radius, center_y - radius, center_x + radius, center_y + radius), outline=circle_color, width=2)

# Draw a diagonal line
padding = 5
draw.line((padding, padding, image_size[0] - padding, image_size[1] - padding), fill=line_color, width=line_width)
draw.line((padding, image_size[1] - padding, image_size[0] - padding, padding), fill=line_color, width=line_width)

img.save("unblock.png")
print("Generated unblock.png")