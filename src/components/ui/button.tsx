// Adapted from shadcn/ui new-york-v4 Button. See LICENSE-shadcn.txt.
import type { ComponentProps } from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'
const buttonVariants = cva(
  'btn inline-flex shrink-0 items-center justify-center gap-2 font-medium whitespace-nowrap transition-colors disabled:opacity-50 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'primary',
        outline: 'outline-btn',
        ghost: 'ghost',
        link: 'text-link',
        destructive: 'destructive',
      },
      size: { default: '', sm: 'sm', icon: 'icon-btn', lg: 'lg' },
    },
    defaultVariants: { variant: 'outline', size: 'default' },
  },
)
export function Button({
  className,
  variant,
  size,
  asChild = false,
  ...props
}: ComponentProps<'button'> & VariantProps<typeof buttonVariants> & { asChild?: boolean }) {
  const Comp = asChild ? Slot : 'button'
  return <Comp data-slot="button" className={cn(buttonVariants({ variant, size }), className)} {...props} />
}
