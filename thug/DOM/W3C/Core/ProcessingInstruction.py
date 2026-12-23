# ProcessingInstruction.py

from .Node import Node


class ProcessingInstruction(Node):
    def __init__(self, doc, target, tag):
        self._target = target
        self.data = str(tag)

        Node.__init__(self, doc, tag)

    @property
    def target(self):
        return self._target

    @property
    def nodeName(self):
        return self._target

    @property
    def nodeType(self):
        return Node.PROCESSING_INSTRUCTION_NODE

    @property
    def nodeValue(self):
        return self.data
