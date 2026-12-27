/** Bộ thành phần cơ bản theo cách của shadcn/ui: mã nguồn nằm trong dự án, dựng trên Radix. */
import { cva, type VariantProps } from "class-variance-authority"
import { clsx, type ClassValue } from "clsx"
import { AlertTriangle, Check, ChevronDown, Info, Loader2, SearchX, X } from "lucide-react"
import { Checkbox as RCheckbox, Dialog, DropdownMenu, Label as RLabel, Popover as RPopover, Slot, Switch as RSwitch, Tabs as RTabs, Tooltip as RTooltip } from "radix-ui"
import { useId, type ComponentProps, type ReactNode } from "react"
import { twMerge } from "tailwind-merge"
import { ApiError } from "@/lib/api"

export const cn = (...c: ClassValue[]) => twMerge(clsx(c))

const button = cva("inline-flex shrink-0 items-center justify-center gap-2 rounded-md font-medium whitespace-nowrap transition-colors disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0", {
  variants: {
    variant: { primary: "bg-solid text-white hover:bg-solid/85", outline: "border bg-surface hover:bg-raised", ghost: "hover:bg-raised", danger: "bg-[#dc2626] text-white hover:bg-[#dc2626]/85" },
    size: { md: "h-9 px-4", sm: "h-8 px-3 text-[13px]", icon: "size-9" },
  },
  defaultVariants: { variant: "primary", size: "md" },
})
type ButtonProps = ComponentProps<"button"> & VariantProps<typeof button> & { asChild?: boolean; busy?: boolean }
export function Button({ className, variant, size, asChild, busy, children, disabled, ...p }: ButtonProps) {
  if (asChild) return <Slot.Root className={cn(button({ variant, size }), className)} {...p}>{children}</Slot.Root>
  return <button type="button" className={cn(button({ variant, size }), className)} disabled={disabled || busy} aria-busy={busy || undefined} {...p}>{busy && <Loader2 className="animate-spin" />}{children}</button>
}
export function Card({ title, desc, actions, className, bodyClass, children }: { title?: ReactNode; desc?: ReactNode; actions?: ReactNode; className?: string; bodyClass?: string; children: ReactNode }) {
  return (
    <section className={cn("min-w-0 rounded-lg border bg-surface", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-start justify-between gap-2 px-4 pt-3.5">
          <div className="min-w-0"><h2 className="text-[15px] font-semibold">{title}</h2>{desc && <p className="text-[13px] text-muted">{desc}</p>}</div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={cn("p-4", bodyClass)}>{children}</div>
    </section>
  )
}
const field = "w-full rounded-md border bg-bg px-3 text-text placeholder:text-muted/80 disabled:opacity-60 aria-invalid:border-danger"
export const Input = ({ className, ...p }: ComponentProps<"input">) => <input className={cn(field, "h-9", className)} {...p} />
export const Textarea = ({ className, ...p }: ComponentProps<"textarea">) => <textarea className={cn(field, "min-h-20 py-2", className)} {...p} />
export function Select({ className, children, ...p }: ComponentProps<"select">) {
  return <span className={cn("relative inline-block w-full", className)}><select className={cn(field, "h-9 appearance-none truncate pr-8")} {...p}>{children}</select><ChevronDown className="pointer-events-none absolute top-2.5 right-2.5 size-4 text-muted" aria-hidden /></span>
}
export function Field({ label, error, hint, children, className }: { label: ReactNode; error?: string; hint?: ReactNode; className?: string; children: (p: { id: string; "aria-invalid"?: true; "aria-describedby"?: string }) => ReactNode }) {
  const id = useId()
  const note = error ?? hint
  return (
    <div className={cn("space-y-1.5", className)}>
      <RLabel.Root htmlFor={id} className="block text-[13px] font-medium">{label}</RLabel.Root>
      {children({ id, "aria-invalid": error ? true : undefined, "aria-describedby": note ? `${id}-n` : undefined })}
      {note && <p id={`${id}-n`} role={error ? "alert" : undefined} className={cn("text-[13px]", error ? "text-danger" : "text-muted")}>{note}</p>}
    </div>
  )
}
export function Toggle({ label, hint, ...p }: { label: string; hint?: ReactNode } & ComponentProps<typeof RSwitch.Root>) {
  const id = useId()
  return (
    <div className="flex items-start gap-3">
      <RSwitch.Root id={id} aria-describedby={hint ? `${id}-h` : undefined} className="mt-0.5 h-5 w-9 shrink-0 rounded-full border bg-raised p-px transition-colors disabled:opacity-50 data-[state=checked]:border-solid data-[state=checked]:bg-solid" {...p}>
        <RSwitch.Thumb className="block size-4 rounded-full bg-muted transition-transform data-[state=checked]:translate-x-4 data-[state=checked]:bg-white" />
      </RSwitch.Root>
      <div><label htmlFor={id} className="font-medium">{label}</label>{hint && <p id={`${id}-h`} className="text-[13px] text-muted">{hint}</p>}</div>
    </div>
  )
}
export const Checkbox = ({ className, ...p }: ComponentProps<typeof RCheckbox.Root>) => (
  <RCheckbox.Root className={cn("grid size-4 shrink-0 place-items-center rounded border border-muted bg-bg data-[state=checked]:border-solid data-[state=checked]:bg-solid", className)} {...p}><RCheckbox.Indicator><Check className="size-3 text-white" /></RCheckbox.Indicator></RCheckbox.Root>
)
const TONE = { neutral: "bg-raised text-muted", primary: "bg-primary/12 text-primary", success: "bg-success/12 text-success", warning: "bg-warning/12 text-warning", danger: "bg-danger/12 text-danger", high: "bg-high/12 text-high" }
export type Tone = keyof typeof TONE
export const Badge = ({ tone = "neutral", icon, children, className }: { tone?: Tone; icon?: ReactNode; children: ReactNode; className?: string }) => <span className={cn("inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium whitespace-nowrap [&_svg]:size-3", TONE[tone], className)}>{icon}{children}</span>
export function Note({ tone = "primary", title, children, action }: { tone?: "primary" | "warning" | "danger"; title?: string; children?: ReactNode; action?: ReactNode }) {
  const I = tone === "primary" ? Info : AlertTriangle
  return (
    <div role={tone === "danger" ? "alert" : "note"} className={cn("flex items-start gap-3 rounded-md border px-3 py-2.5 text-[13px]", { primary: "border-primary/35 bg-primary/8", warning: "border-warning/40 bg-warning/8", danger: "border-danger/40 bg-danger/8" }[tone])}>
      <I className={cn("mt-0.5 size-4 shrink-0", { primary: "text-primary", warning: "text-warning", danger: "text-danger" }[tone])} aria-hidden />
      <div className="min-w-0 flex-1">{title && <p className="font-medium">{title}</p>}{children}</div>{action}
    </div>
  )
}
export const Skeleton = ({ className }: { className?: string }) => <div aria-hidden className={cn("animate-pulse rounded bg-raised", className)} />
export const Loading = ({ rows = 4 }: { rows?: number }) => <div role="status" aria-label="Đang tải" className="space-y-2.5">{Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-8" />)}</div>
export const Empty = ({ title = "Chưa có dữ liệu", children, action }: { title?: string; children?: ReactNode; action?: ReactNode }) => (
  <div className="flex flex-col items-center gap-2 px-4 py-10 text-center"><SearchX className="size-7 text-muted" aria-hidden /><p className="font-medium">{title}</p>{children && <p className="max-w-md text-[13px] text-muted">{children}</p>}{action}</div>
)
export function Failure({ error, retry }: { error: unknown; retry?: () => void }) {
  const e = error instanceof ApiError ? error : null
  return <Note tone="danger" title={e?.message ?? "Có lỗi khi hiển thị dữ liệu."} action={retry && <Button size="sm" variant="outline" onClick={retry}>Thử lại</Button>}>{e && <p className="text-muted">Mã lỗi: {e.code}</p>}</Note>
}
/** Trạng thái tải, lỗi và nội dung cho một truy vấn. */
export function Load<T>({ q, rows, children }: { q: { data: T | undefined; error: unknown; refetch: () => unknown }; rows?: number; children: (d: T) => ReactNode }) {
  if (q.data !== undefined) return <>{children(q.data)}</>
  return q.error ? <Failure error={q.error} retry={() => void q.refetch()} /> : <Loading rows={rows} />
}
export function Tip({ text, children }: { text: ReactNode; children: ReactNode }) {
  return <RTooltip.Root><RTooltip.Trigger asChild>{children}</RTooltip.Trigger><RTooltip.Portal><RTooltip.Content sideOffset={6} collisionPadding={8} className="z-60 max-w-72 rounded-md border bg-raised px-2.5 py-1.5 text-xs text-text shadow-lg">{text}</RTooltip.Content></RTooltip.Portal></RTooltip.Root>
}
export const TipProvider = RTooltip.Provider
const overlay = "fixed inset-0 z-40 bg-black/60"
interface PanelProps { open: boolean; onOpenChange: (o: boolean) => void; title: ReactNode; desc?: ReactNode; children: ReactNode; footer?: ReactNode }
function Panel({ open, onOpenChange, title, desc, children, footer, className }: PanelProps & { className: string }) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className={overlay} />
        <Dialog.Content className={cn("fixed z-50 flex flex-col border bg-surface shadow-xl focus:outline-none", className)} {...(desc ? {} : { "aria-describedby": undefined })}>
          <header className="flex items-start gap-3 border-b px-5 py-3.5"><div className="min-w-0 flex-1"><Dialog.Title className="text-base font-semibold">{title}</Dialog.Title>{desc && <Dialog.Description className="text-[13px] text-muted">{desc}</Dialog.Description>}</div><Dialog.Close asChild><Button variant="ghost" size="icon" className="-mt-1 -mr-2" aria-label="Đóng"><X /></Button></Dialog.Close></header>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
          {footer && <footer className="flex flex-wrap justify-end gap-2 border-t px-5 py-3">{footer}</footer>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
export const Modal = (p: PanelProps) => <Panel {...p} className="top-1/2 left-1/2 max-h-[90dvh] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-lg" />
export const Drawer = (p: PanelProps) => <Panel {...p} className="inset-y-0 right-0 w-full max-w-2xl border-y-0 border-r-0" />
export function Confirm({ open, onOpenChange, title, children, confirm, busy, onConfirm }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; children: ReactNode; confirm: string; busy?: boolean; onConfirm: () => void }) {
  return <Modal open={open} onOpenChange={onOpenChange} title={title} footer={<><Button variant="outline" onClick={() => onOpenChange(false)}>Giữ lại</Button><Button variant="danger" busy={busy} onClick={onConfirm}>{confirm}</Button></>}>{children}</Modal>
}
export const Menu = DropdownMenu.Root
export const MenuTrigger = DropdownMenu.Trigger
export const MenuContent = ({ className, ...p }: ComponentProps<typeof DropdownMenu.Content>) => <DropdownMenu.Portal><DropdownMenu.Content align="end" sideOffset={6} collisionPadding={8} className={cn("z-50 max-h-96 min-w-48 overflow-y-auto rounded-md border bg-surface p-1 shadow-xl", className)} {...p} /></DropdownMenu.Portal>
const item = "flex w-full cursor-pointer items-center gap-2 rounded px-2.5 py-1.5 text-[13px] outline-none data-[disabled]:opacity-50 data-[highlighted]:bg-raised [&_svg]:size-4 [&_svg]:text-muted"
export const MenuItem = ({ className, ...p }: ComponentProps<typeof DropdownMenu.Item>) => <DropdownMenu.Item className={cn(item, className)} {...p} />
export const MenuCheck = ({ children, ...p }: ComponentProps<typeof DropdownMenu.CheckboxItem>) => <DropdownMenu.CheckboxItem className={cn(item, "pl-7 relative")} onSelect={(e) => e.preventDefault()} {...p}><DropdownMenu.ItemIndicator className="absolute left-2"><Check /></DropdownMenu.ItemIndicator>{children}</DropdownMenu.CheckboxItem>
export const Pop = ({ trigger, children, className, ...p }: { trigger: ReactNode; children: ReactNode; className?: string } & ComponentProps<typeof RPopover.Root>) => <RPopover.Root {...p}><RPopover.Trigger asChild>{trigger}</RPopover.Trigger><RPopover.Portal><RPopover.Content align="end" sideOffset={8} collisionPadding={8} className={cn("z-50 rounded-lg border bg-surface shadow-xl", className)}>{children}</RPopover.Content></RPopover.Portal></RPopover.Root>
export function Tabs({ value, onChange, items, children, label }: { value: string; onChange: (v: string) => void; items: { value: string; label: ReactNode }[]; children: ReactNode; label: string }) {
  return (
    <RTabs.Root value={value} onValueChange={onChange}>
      <RTabs.List aria-label={label} className="no-print mb-4 flex gap-1 overflow-x-auto border-b">{items.map((t) => <RTabs.Trigger key={t.value} value={t.value} className="-mb-px border-b-2 border-transparent px-3 py-2 font-medium whitespace-nowrap text-muted hover:text-text data-[state=active]:border-primary data-[state=active]:text-text">{t.label}</RTabs.Trigger>)}</RTabs.List>
      <RTabs.Content value={value} className="focus-visible:outline-none">{children}</RTabs.Content>
    </RTabs.Root>
  )
}
export const Bar = ({ value, label, tone = "primary" }: { value: number; label: string; tone?: "primary" | "danger" | "success" }) => (
  <div role="progressbar" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={100} className="h-2 overflow-hidden rounded-full bg-raised"><div className={cn("h-full rounded-full transition-[width] duration-300", { primary: "bg-primary", danger: "bg-danger", success: "bg-success" }[tone])} style={{ width: `${value}%` }} /></div>
)
export const KV = ({ items, cols = 2 }: { items: [ReactNode, ReactNode][]; cols?: 1 | 2 | 3 }) => (
  <dl className={cn("grid gap-x-6 gap-y-3", { 1: "", 2: "sm:grid-cols-2", 3: "sm:grid-cols-2 lg:grid-cols-3" }[cols])}>{items.map(([k, v], i) => <div key={i} className="min-w-0"><dt className="text-[13px] text-muted">{k}</dt><dd className="font-medium break-words tabular-nums">{v}</dd></div>)}</dl>
)
