import { ChevronDown, FolderOpen, Package } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/cn";
import { Button } from "./Button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "./DropdownMenu";
import { Input, type InputProps } from "./Input";

interface PathInputProps extends InputProps {
  onBrowse: () => void;
  directory?: {
    fileLabel: string;
    folderLabel: string;
    onBrowse: () => void;
  };
}

/** Keep the field and browse action in place when a format also accepts directories. */
export function PathInput({
  onBrowse,
  directory,
  disabled,
  className,
  ...input
}: PathInputProps) {
  const { t } = useTranslation();
  const browse = (
    <Button
      type="button"
      variant="secondary"
      size="md"
      disabled={disabled}
      onClick={directory ? undefined : onBrowse}
    >
      {!directory && <FolderOpen className="size-3.5" />}
      {t("common.browse")}
      {directory && <ChevronDown className="size-3.5" />}
    </Button>
  );

  return (
    <div data-path-input="" className="flex items-center gap-2">
      <Input {...input} mono disabled={disabled} className={cn("min-w-0 flex-1", className)} />
      {directory ? (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>{browse}</DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={() => onBrowse()}>
              <Package className="size-3.5" />
              {directory.fileLabel}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => directory.onBrowse()}>
              <FolderOpen className="size-3.5" />
              {directory.folderLabel}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ) : browse}
    </div>
  );
}
