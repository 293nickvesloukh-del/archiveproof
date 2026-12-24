"""Desktop front end. All file/network work runs on a worker thread."""
from __future__ import annotations
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser
from pathlib import Path
from datetime import datetime

from .app import audit


def launch():
    root = tk.Tk()
    root.title("ArchiveProof — Migration audit")
    root.geometry("770x650")
    root.minsize(630, 590)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure("Title.TLabel", font=("TkDefaultFont", 20, "bold"))
    style.configure("Sub.TLabel", foreground="#526174")
    outer = ttk.Frame(root, padding=18)
    outer.pack(fill="both", expand=True)
    ttk.Label(outer, text="ArchiveProof", style="Title.TLabel").pack(anchor="w")
    ttk.Label(outer, text="Verify copied originals without modifying source or destination.", style="Sub.TLabel").pack(anchor="w", pady=(0, 10))
    sources = []
    listbox = tk.Listbox(outer, height=5, selectmode="extended")
    listbox.pack(fill="x")
    buttons = ttk.Frame(outer)
    buttons.pack(fill="x", pady=5)

    def add(paths):
        for p in paths:
            if p and p not in sources:
                sources.append(p)
                listbox.insert("end", p)

    def remove():
        for i in reversed(listbox.curselection()):
            listbox.delete(i)
            sources.pop(i)

    widgets = []
    def btn(parent, text, cmd):
        b = ttk.Button(parent, text=text, command=cmd)
        b.pack(side="left", padx=(0, 6))
        widgets.append(b)
        return b

    btn(buttons, "Add ZIP parts", lambda: add(filedialog.askopenfilenames(filetypes=[("ZIP archives","*.zip")])))
    btn(buttons, "Add folder", lambda: add([filedialog.askdirectory()]))
    btn(buttons, "Remove selected", remove)
    form = ttk.LabelFrame(outer, text="Destination and output", padding=10)
    form.pack(fill="x", pady=8)
    form.columnconfigure(1, weight=1)
    dest_type = tk.StringVar(value="local")
    dest = tk.StringVar()
    server = tk.StringVar()
    key = tk.StringVar()
    output = tk.StringVar(value=str(Path.home() / ("ArchiveProof-" + datetime.now().strftime("%Y%m%d-%H%M%S"))))
    cache = tk.StringVar()
    mode = tk.StringVar(value="verify")
    http = tk.BooleanVar(value=False)

    def field(row, label, var, choose=None, mask=False):
        ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=3, padx=(0,7))
        e = ttk.Entry(form, textvariable=var, show="•" if mask else "")
        e.grid(row=row, column=1, sticky="ew", pady=3)
        widgets.append(e)
        if choose:
            b = ttk.Button(form, text="Browse", command=lambda: (lambda p: var.set(p) if p else None)(choose()))
            b.grid(row=row, column=2, padx=(6,0))
            widgets.append(b)
    choices = ttk.Frame(form)
    choices.grid(row=0, column=1, sticky="w")
    for label, value in [("Local / NAS", "local"), ("Immich", "immich")]:
        w = ttk.Radiobutton(choices, text=label, variable=dest_type, value=value)
        w.pack(side="left", padx=5)
        widgets.append(w)
    field(1,"Local folder",dest,filedialog.askdirectory)
    field(2,"Immich URL",server)
    field(3,"API key",key,mask=True)
    w = ttk.Combobox(form,textvariable=mode,values=["verify","index","deep"],state="readonly",width=12)
    ttk.Label(form,text="Immich mode").grid(row=4,column=0,sticky="w")
    w.grid(row=4,column=1,sticky="w")
    widgets.append(w)
    cb=ttk.Checkbutton(form,text="Allow HTTP only on trusted LAN",variable=http)
    cb.grid(row=5,column=1,sticky="w")
    widgets.append(cb)
    field(6,"New report folder",output)
    field(7,"Optional source cache",cache,lambda: filedialog.asksaveasfilename(defaultextension=".sqlite"))
    ttk.Label(outer,text="Verify = download indexed matches; deep = download every visible owned original.",style="Sub.TLabel",wraplength=730).pack(anchor="w")
    status = tk.StringVar(value="Ready. Select all Takeout ZIP parts.")
    ttk.Label(outer,textvariable=status,wraplength=730).pack(anchor="w",pady=8)
    bar=ttk.Progressbar(outer,mode="indeterminate")
    bar.pack(fill="x")
    actions=ttk.Frame(outer)
    actions.pack(fill="x",pady=10)
    results=queue.Queue()
    cancelling=threading.Event()
    running=False
    last=None
    def open_report():
        if last:
            webbrowser.open(last.resolve().as_uri())
    def start():
        nonlocal running,last
        if running:
            return
        if not sources:
            messagebox.showerror("Source required","Add one or more ZIP files or folders.")
            return
        if not output.get().strip():
            messagebox.showerror("Output required","Enter a new report directory.")
            return
        local=dest_type.get()=="local"
        values=(list(sources),output.get(),dest.get() if local else None,server.get() if not local else None,
                key.get() if not local else None,mode.get(),http.get(),cache.get() or None)
        running=True
        last=None
        cancelling.clear()
        open_button.configure(state="disabled")
        start_button.configure(state="disabled")
        cancel_button.configure(state="normal")
        for widget in widgets:
            widget.state(["disabled"])
        bar.start(10)
        def worker():
            try:
                result,path=audit(*values,progress=lambda m: results.put(("progress",m)),cancel=cancelling.is_set)
                results.put(("done",(result,path)))
            except Exception as e:
                results.put(("error",str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def poll():
        nonlocal running,last
        try:
            while True:
                k,v=results.get_nowait()
                if k=="progress":
                    status.set(v)
                    continue
                running=False
                bar.stop()
                start_button.configure(state="normal")
                cancel_button.configure(state="disabled")
                for widget in widgets:
                    widget.state(["!disabled"])
                if k=="done":
                    result,last=v
                    status.set(f"Finished: {result['counts']}. Open report for evidence.")
                    open_button.configure(state="normal")
                else:
                    status.set(v)
        except queue.Empty:
            pass
        root.after(100,poll)
    start_button=ttk.Button(actions,text="Start audit",command=start)
    start_button.pack(side="left")
    cancel_button=ttk.Button(actions,text="Cancel",command=cancelling.set,state="disabled")
    cancel_button.pack(side="left",padx=8)
    open_button=ttk.Button(actions,text="Open HTML report",command=open_report,state="disabled")
    open_button.pack(side="left")
    def close():
        if running:
            cancelling.set()
            status.set("Cancelling. Wait for the active read to finish, then close.")
        else:
            root.destroy()
    root.protocol("WM_DELETE_WINDOW",close)
    root.after(100,poll)
    root.mainloop()
