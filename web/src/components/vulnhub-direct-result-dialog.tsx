"use client";

import * as React from "react";

import { CheckCircle2Icon, CircleAlertIcon, FolderIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { cn } from "@/lib/utils";

export interface VulnhubDirectResultItem {
  findingId: string;
  name: string;
  projectLabel?: string;
  ok: boolean;
  code?: string;
  message?: string;
  missing?: string[];
}

interface VulnhubDirectResultDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  items: VulnhubDirectResultItem[];
}

/**
 * Receipts for direct "send to project" submissions from the Findings table.
 * Each finding is routed to the VulnHub project bound to its task; this dialog
 * only displays outcomes (project, code, message, missing gate elements).
 */
export function VulnhubDirectResultDialog({ open, onOpenChange, items }: VulnhubDirectResultDialogProps) {
  const { t } = useLiveTranslation();
  const okCount = items.filter((item) => item.ok).length;
  const failedCount = items.length - okCount;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("vulnhubAction.direct.title")}</DialogTitle>
          <DialogDescription>{t("vulnhubAction.direct.description")}</DialogDescription>
        </DialogHeader>

        <p
          className={cn(
            "rounded-md border px-3 py-2 text-sm",
            failedCount === 0
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
              : "border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100",
          )}
        >
          {t("vulnhubAction.direct.summary", { ok: okCount, failed: failedCount })}
        </p>

        <div className="flex max-h-[52vh] flex-col gap-2 overflow-y-auto pr-1">
          {items.map((item, index) => (
            <div key={`${item.findingId}:${index}`} className="rounded-lg border bg-card/60 p-3">
              <div className="flex min-w-0 items-start gap-2">
                {item.ok ? (
                  <CheckCircle2Icon
                    className="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                    aria-hidden="true"
                  />
                ) : (
                  <CircleAlertIcon className="mt-0.5 size-4 shrink-0 text-destructive" aria-hidden="true" />
                )}
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span className="min-w-0 break-words font-medium text-sm">{item.name}</span>
                    <Badge
                      variant="outline"
                      className={cn(
                        "shrink-0 font-normal text-[11px]",
                        item.ok
                          ? "border-emerald-500/40 text-emerald-700 dark:text-emerald-300"
                          : "border-destructive/40 text-destructive",
                      )}
                    >
                      {item.ok ? t("vulnhubAction.direct.success") : t("vulnhubAction.direct.failed")}
                    </Badge>
                  </div>
                  {item.projectLabel ? (
                    <p className="flex items-center gap-1 break-all text-muted-foreground text-xs">
                      <FolderIcon className="size-3 shrink-0" aria-hidden="true" />
                      {t("vulnhubAction.direct.project", { project: item.projectLabel })}
                    </p>
                  ) : null}
                  {item.code ? (
                    <p className="break-all font-mono text-[11px] text-muted-foreground">
                      {t("vulnhubAction.direct.code", { code: item.code })}
                    </p>
                  ) : null}
                  {item.message ? (
                    <p className="break-words text-destructive text-xs leading-relaxed">{item.message}</p>
                  ) : null}
                  {item.missing && item.missing.length > 0 ? (
                    <div className="space-y-1 rounded-md border border-destructive/25 bg-destructive/5 p-2">
                      <p className="font-medium text-destructive text-xs">
                        {t("vulnhubAction.direct.missing")}
                      </p>
                      <ul className="ml-4 list-disc space-y-0.5 text-destructive text-xs leading-relaxed">
                        {item.missing.map((entry, i) => (
                          <li key={i} className="break-words">
                            {entry}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              </div>
            </div>
          ))}
        </div>

        <DialogFooter>
          <Button type="button" onClick={() => onOpenChange(false)}>
            {t("vulnhubAction.action.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
