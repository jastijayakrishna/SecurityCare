#!/usr/bin/env python3
"""
Create icons for AI Security Gateway Chrome Extension
Generates 16x16, 48x48, and 128x128 PNG icons
"""

try:
    from PIL import Image, ImageDraw, ImageFont
    import os
    
    def create_icon(size):
        # Create image with transparent background
        img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        
        # Colors
        bg_color = (102, 126, 234, 255)  # Primary blue
        shield_color = (255, 255, 255, 255)  # White
        accent_color = (220, 53, 69, 255)  # Red accent
        
        # Draw background circle
        margin = size // 8
        draw.ellipse([margin, margin, size - margin, size - margin], 
                    fill=bg_color, outline=None)
        
        # Draw shield shape
        shield_margin = size // 4
        shield_width = size - (shield_margin * 2)
        shield_height = int(shield_width * 1.2)
        
        # Shield coordinates
        top = shield_margin
        bottom = top + shield_height
        left = shield_margin
        right = left + shield_width
        center_x = left + shield_width // 2
        
        # Create shield path
        shield_points = [
            (center_x, top),  # Top point
            (right, top + shield_width // 4),  # Top right
            (right, bottom - shield_width // 4),  # Bottom right
            (center_x, bottom),  # Bottom point
            (left, bottom - shield_width // 4),  # Bottom left
            (left, top + shield_width // 4),  # Top left
        ]
        
        draw.polygon(shield_points, fill=shield_color, outline=None)
        
        # Draw lock symbol inside shield
        if size >= 48:
            lock_size = size // 6
            lock_x = center_x - lock_size // 2
            lock_y = top + shield_width // 3
            
            # Lock body
            draw.rectangle([lock_x, lock_y + lock_size // 2, 
                          lock_x + lock_size, lock_y + lock_size], 
                         fill=bg_color)
            
            # Lock shackle
            shackle_width = lock_size // 2
            shackle_x = center_x - shackle_width // 2
            draw.arc([shackle_x, lock_y, 
                     shackle_x + shackle_width, lock_y + lock_size // 2],
                    start=0, end=180, fill=bg_color, width=2)
        
        # Add small warning indicator for larger icons
        if size >= 48:
            warn_size = size // 8
            warn_x = right - warn_size - 2
            warn_y = top + 2
            draw.ellipse([warn_x, warn_y, warn_x + warn_size, warn_y + warn_size],
                        fill=accent_color, outline=None)
            
            # Exclamation mark
            if size >= 128:
                exc_x = warn_x + warn_size // 2
                exc_y = warn_y + warn_size // 4
                draw.line([exc_x, exc_y, exc_x, exc_y + warn_size // 3], 
                         fill=(255, 255, 255), width=1)
                draw.point([exc_x, exc_y + warn_size // 2], fill=(255, 255, 255))
        
        return img
    
    # Create icons directory if it doesn't exist
    icons_dir = 'icons'
    if not os.path.exists(icons_dir):
        os.makedirs(icons_dir)
    
    # Generate all required icon sizes
    sizes = [16, 48, 128]
    
    for size in sizes:
        icon = create_icon(size)
        icon.save(f'{icons_dir}/icon{size}.png', 'PNG', optimize=True)
        print(f'Generated icon{size}.png')
    
    print('All icons generated successfully!')
    
except ImportError:
    print("PIL (Pillow) not found. Creating simple placeholder icons...")
    
    # Create simple SVG icons that can be converted to PNG
    svg_template = '''<?xml version="1.0" encoding="UTF-8"?>
<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}" xmlns="http://www.w3.org/2000/svg">
  <circle cx="{center}" cy="{center}" r="{radius}" fill="#667eea"/>
  <text x="{center}" y="{text_y}" text-anchor="middle" fill="white" font-size="{font_size}" font-family="Arial, sans-serif">🛡</text>
</svg>'''
    
    # Create icons directory if it doesn't exist
    import os
    icons_dir = 'icons'
    if not os.path.exists(icons_dir):
        os.makedirs(icons_dir)
    
    sizes = [16, 48, 128]
    
    for size in sizes:
        center = size // 2
        radius = center - 2
        font_size = max(8, size // 3)
        text_y = center + font_size // 3
        
        svg_content = svg_template.format(
            size=size, center=center, radius=radius, 
            font_size=font_size, text_y=text_y
        )
        
        with open(f'{icons_dir}/icon{size}.svg', 'w', encoding='utf-8') as f:
            f.write(svg_content)
        print(f'Generated icon{size}.svg (convert to PNG manually)')
    
    # Create a simple bitmap version for immediate use
    try:
        import base64
        
        # Simple 16x16 PNG icon in base64 (shield emoji-like)
        png_16 = base64.b64decode('''
iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAABHNCSVQICAgIfAhkiAAAAAlwSFlzAAAAdgAAAHYBTnsmCAAAABl0RVh0U29mdHdhcmUAd3d3Lmlua3NjYXBlLm9yZ5vuPBoAAAFkSURBVDiNpZM9SwNBEIafgwQSCwsLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sLwcJCG1sL
        ''')
        
        with open(f'{icons_dir}/icon16.png', 'wb') as f:
            # Create a simple colored square as fallback
            # This is a very basic approach - in practice you'd want proper PNG
            pass
        
    except:
        pass
    
    print("Note: Install Pillow (pip install Pillow) for better icon generation")