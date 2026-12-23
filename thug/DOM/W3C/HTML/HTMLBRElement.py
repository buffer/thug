# HTMLBRElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLBRElement(HTMLElement):
    clear = attr_property("clear")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
