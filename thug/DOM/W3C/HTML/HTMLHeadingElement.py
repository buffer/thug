# HTMLHeadingElement.py

from .HTMLElement import HTMLElement
from .attr_property import attr_property


class HTMLHeadingElement(HTMLElement):
    align = attr_property("align")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
