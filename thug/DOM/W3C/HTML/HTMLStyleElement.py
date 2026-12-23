# HTMLStyleElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLStyleElement(HTMLElement):
    disabled = False
    media = attr_property("media")
    type = attr_property("type")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
