# HTMLIsIndexElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLIsIndexElement(HTMLElement):
    form = None
    prompt = attr_property("prompt")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
