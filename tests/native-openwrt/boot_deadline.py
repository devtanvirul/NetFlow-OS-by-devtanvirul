"""Offline qualification helpers; no VM invocation."""
import math
import re
import time

class BootDeadlineExpired(TimeoutError):
    pass

class BootDeadline:
    SECONDS=240
    def __init__(self, started, clock=time.monotonic):
        self.clock=clock
        if not isinstance(started,(int,float)) or not math.isfinite(started):
            raise BootDeadlineExpired('invalid clock')
        self.end=started+self.SECONDS
        self.last=started
    def remaining(self, cap=None):
        now=self.clock()
        if not math.isfinite(now) or now<self.last or now>=self.end:
            raise BootDeadlineExpired('absolute boot deadline')
        self.last=now
        left=self.end-now
        if cap is not None:
            if not math.isfinite(cap) or cap<=0:
                raise BootDeadlineExpired('invalid wait cap')
            left=min(left,cap)
        return left

def same_warm_process(first_pid,second_pid,alive,first_id,second_id):
    pattern=r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
    return (type(first_pid) is int and first_pid>1 and type(second_pid) is int
            and first_pid==second_pid and alive is True
            and isinstance(first_id,str) and isinstance(second_id,str)
            and re.fullmatch(pattern,first_id) is not None
            and re.fullmatch(pattern,second_id) is not None
            and first_id!=second_id)
