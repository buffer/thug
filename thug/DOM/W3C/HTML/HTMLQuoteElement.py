# HTMLQuoteElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLQuoteElement(HTMLElement):
    cite = attr_property("cite")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
