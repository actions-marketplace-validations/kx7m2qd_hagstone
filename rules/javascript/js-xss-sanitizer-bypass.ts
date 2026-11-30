import { Component } from '@angular/core';
import { DomSanitizer, SecurityContext } from '@angular/platform-browser';
import DOMPurify from 'dompurify';

@Component({ selector: 'app-search', template: '<div [innerHTML]="searchValue"></div>' })
export class SearchResultComponent {
  searchValue: any;
  constructor(private sanitizer: DomSanitizer) {}

  show(queryParam: string, rows: { description: any }[]) {
    // ruleid: js-xss-sanitizer-bypass
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam);
    for (let i = 0; i < rows.length; i++) {
      // ruleid: js-xss-sanitizer-bypass
      rows[i].description = this.sanitizer.bypassSecurityTrustHtml(rows[i].description);
    }
  }

  video(id: string) {
    // ruleid: js-xss-sanitizer-bypass
    return this.sanitizer.bypassSecurityTrustResourceUrl(`https://www.youtube.com/embed/${id}`);
  }

  fixed() {
    // ok: js-xss-sanitizer-bypass
    return this.sanitizer.bypassSecurityTrustHtml('<b>Welcome</b>');
  }

  cleaned(html: string) {
    // ok: js-xss-sanitizer-bypass
    const a = this.sanitizer.bypassSecurityTrustHtml(this.sanitizer.sanitize(SecurityContext.HTML, html));
    // ok: js-xss-sanitizer-bypass
    const b = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(html));
    return [a, b];
  }
}
