# HTMLDirectoryElement.py

from .bool_property import bool_property
from .HTMLElement import HTMLElement


class HTMLDirectoryElement(HTMLElement):
    compact = bool_property("compact")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
