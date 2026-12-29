def actor(name):
    value=' '.join(name.split()).casefold()
    if not (0<len(value)<=80 and value.isascii()): raise ValueError('Use a short ASCII actor ID')
    return value

