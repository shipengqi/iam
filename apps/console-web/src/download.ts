// 附件下载 seam：把「服务端 Content-Disposition → 浏览器下载」收成两个纯函数。
// 文件名只取 basename，绝不信任响应头里的路径；对象 URL 延后一拍释放，
// 避免部分浏览器在 click 后立即 revoke 导致下载被取消。

/**
 * 解析 Content-Disposition 的文件名。优先 RFC 5987 的 filename*，其次普通 filename；
 * 去掉任何目录前缀（只保留最后一段），空值返回 null 由调用方给默认名。
 */
export function attachmentFilename(header: string | null): string | null {
  if (!header) return null;
  const extended = /filename\*\s*=\s*(?:UTF-8'')?([^;]+)/i.exec(header);
  let raw = "";
  if (extended) {
    try {
      raw = decodeURIComponent(extended[1].trim());
    } catch {
      raw = extended[1].trim();
    }
  } else {
    const plain = /filename\s*=\s*("?)([^";]+)\1/i.exec(header);
    raw = plain ? plain[2] : "";
  }
  const base = raw.split(/[\\/]/).pop()?.trim() ?? "";
  return base || null;
}

/** 触发浏览器下载。filename 由调用方提供（已通过 attachmentFilename 规范化）。 */
export function saveFile(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
