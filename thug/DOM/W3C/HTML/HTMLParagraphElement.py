# HTMLParagraphElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLParagraphElement(HTMLElement):
    align = attr_property("align")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
