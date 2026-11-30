# Application services: the workflows (submission, export, erasure, import) used by the API routes.
# Services hold the business steps; routes only handle HTTP; the engine holds the security rules;
# the repo layer holds data access.


class ServiceError(Exception):
    """A business-rule refusal. main.py turns it into a JSON error with a stable ErrorCode (never a stack trace)."""

    def __init__(self, StatusCode, ErrorCode, Message, **Extra):
        super().__init__(Message)
        self.StatusCode = StatusCode
        self.ErrorCode = ErrorCode
        self.Message = Message
        self.Extra = Extra

    def ToDetail(self):
        return {"ErrorCode": self.ErrorCode, "Message": self.Message, **self.Extra}
