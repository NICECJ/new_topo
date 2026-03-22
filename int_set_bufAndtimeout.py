from p4utils.utils.sswitch_thrift_API import SimpleSwitchThriftAPI
#设置buf大小与timeout时间
THRIFT_PORT = 9090
CXT_ID = 0
LIST_ID = 1   # ← 关键：用 1

api = SimpleSwitchThriftAPI(THRIFT_PORT)
c = api.client

def set_buf(n):
    try: c.bm_learning_set_buffer_size(LIST_ID, n); print("buffer_size ok (no cxt)")
    except: c.bm_learning_set_buffer_size(CXT_ID, LIST_ID, n); print("buffer_size ok (with cxt)")

def set_to(ms):
    try: c.bm_learning_set_timeout(LIST_ID, ms); print("timeout ok (no cxt)")
    except: c.bm_learning_set_timeout(CXT_ID, LIST_ID, ms); print("timeout ok (with cxt)")

try:
    set_buf(3)
    set_to(10)
except Exception as e:
    print("setter not supported on this build:", e)
