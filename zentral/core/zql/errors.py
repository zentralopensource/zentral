class ZQLError(Exception):
    pass


class ZQLSyntaxError(ZQLError):
    def __init__(self, message, line, column, offset):
        super().__init__(f"{message} at line {line}, column {column}")
        self.message = message
        # line and column start at 1, offset is the index in the text of the query
        self.line = line
        self.column = column
        self.offset = offset

    def __reduce__(self):
        # args has the message of str() only, and pickle and copy call __init__ with args
        return type(self), (self.message, self.line, self.column, self.offset), self.__dict__


class ZQLCheckError(ZQLError):
    pass
