export const token = (key: string) =>
  getComputedStyle(document.documentElement)
    .getPropertyValue('--' + key)
    .trim()
