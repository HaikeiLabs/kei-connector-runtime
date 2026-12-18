### Security: environment assignments are not recorded as the executable

Environment assignments before a shell command could be recorded as the
command's executable in harness tool records. They are now skipped, and no
part of an assignment is recorded. When the executable cannot be told apart
from an assignment's value, it is left out of the record.
