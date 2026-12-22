# HTMLPreElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLPreElement(HTMLElement):
    width = attr_property("width", int)

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
