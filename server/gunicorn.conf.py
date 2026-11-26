# Without --config, gunicorn reads ./gunicorn.conf.py from the directory it starts in. --chdir does not
# apply: gunicorn reads the file before it changes to that directory. Start gunicorn in this directory.
import logging


logger = logging.getLogger("server.gunicorn")


control_socket_disable = True


def worker_exit(server, worker):
    # Flush buffered events before the worker goes away. Under threaded
    # (gthread) workers the producer's own SIGTERM handler is never installed -
    # post_event runs on a worker thread, not the main thread - so this hook is
    # what stops the sender threads and drains their queues on worker recycle.
    from zentral.core.queues import queues
    logger.info("Worker exit: stop event queues")
    queues.stop()
