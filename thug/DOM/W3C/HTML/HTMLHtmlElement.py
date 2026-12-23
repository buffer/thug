# HTMLHtmlElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLHtmlElement(HTMLElement):
    version = attr_property("version")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
