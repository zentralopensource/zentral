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


# The refusals of a store that a caller can act on. The message of the store is for the logs, and is not in them.


class ZQLStoreError(ZQLError):
    pass


class ZQLQueryTooExpensive(ZQLStoreError):
    # the same query will not run later: it has to read less
    def __init__(self, dimension=None):
        message = "the query asks for more than the store allows"
        if dimension:
            message = f"{message}: {dimension}"
        super().__init__(message)
        # the limit that stopped the query, by its name in a cost, or None when the store does not say
        self.dimension = dimension

    def __reduce__(self):
        # args has the message, and pickle and copy call __init__ with args
        return type(self), (self.dimension,), self.__dict__


class ZQLStoreBusy(ZQLStoreError):
    # the same query can run later
    def __init__(self):
        super().__init__("too many queries run at the same time")

    def __reduce__(self):
        return type(self), (), self.__dict__


class ZQLStoreUnreachable(ZQLStoreError):
    def __init__(self):
        super().__init__("the store does not answer")

    def __reduce__(self):
        return type(self), (), self.__dict__
